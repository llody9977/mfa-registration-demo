package main

import (
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// RFC 6238 Appendix B uses the first 20 bytes for SHA-1 and all 32 for SHA-256.
const vectorKey = "12345678901234567890123456789012"
const start = int64(1798525815) // 14:30:15 in Singapore on 29 December 2026

func TestRFC6238(t *testing.T) {
	for _, v := range []struct {
		unix         int64
		sha1, sha256 uint32
	}{
		{59, 94287082, 46119246},
		{1111111109, 7081804, 68084774},
		{1111111111, 14050471, 67062674},
		{1234567890, 89005924, 91819424},
		{2000000000, 69279037, 90698825},
		{20000000000, 65353130, 77737706},
	} {
		for _, test := range []struct {
			algorithm, key string
			want           uint32
		}{
			{"SHA1", vectorKey[:20], v.sha1},
			{"SHA256", vectorKey, v.sha256},
		} {
			c := calculate(test.algorithm, []byte(test.key), v.unix/period)
			if c.value%100_000_000 != test.want || c.code != fmt.Sprintf("%06d", test.want%1_000_000) {
				t.Errorf("RFC %s vector failed at %d", test.algorithm, v.unix)
			}
		}
	}
	current := calculate("SHA256", []byte(vectorKey), start/period)
	next := calculate("SHA256", []byte(vectorKey), start/period+1)
	if current.code != "211001" || current.offset != 9 || next.code != "267873" {
		t.Fatal("unexpected results across the 30-second interval boundary")
	}
}

func invoke(t *testing.T, e *engine, at int64, c command, result string) reply {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	body := e.call(string(raw), at)
	var r reply
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatal(err)
	}
	if r.Result != result {
		t.Fatalf("expected %q, got %q", result, r.Result)
	}
	if r.Now != at || r.Expires != (at/3600+1)*3600 || r.Profiles == nil || r.FailureLimit != 3 {
		t.Fatal("incorrect clock, profile list or attempt limit")
	}
	if (r.Window != nil) != (result == "window") {
		t.Fatal("only a successful window request should return a calculation")
	}
	if r.Window != nil && (!r.OK || r.Window.Interval != at/period || r.Window.Secret == "") {
		t.Fatal("incorrect window or missing secret key")
	}
	if result != "created" && (r.Secret != "" || r.URI != "") {
		t.Fatal("only creation should return setup details at the top level")
	}
	// Even with multiple profiles, expose just one key at setup or in the
	// selected calculation. Disabled, removed and expired profiles expose none.
	wantSecrets := 0
	if result == "created" || result == "window" {
		wantSecrets = 1
	}
	if strings.Count(body, `"secret":`) != wantSecrets {
		t.Fatal("unexpected number of secret keys in " + result + " response")
	}
	return r
}

func TestEnrollmentAndRedaction(t *testing.T) {
	for _, test := range []struct {
		name, requested, algorithm string
		keyBytes                   int
	}{
		{"default", "", "SHA1", 20},
		{"SHA1", "SHA1", "SHA1", 20},
		{"SHA256", "SHA256", "SHA256", 32},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkEnrollment(t, test.requested, test.algorithm, test.keyBytes)
		})
	}
}

func checkEnrollment(t *testing.T, requested, algorithm string, keyBytes int) {
	var e engine
	setup := invoke(t, &e, start, command{Op: "create", Name: "sam", Algorithm: requested}, "created")
	if len(setup.ID) < 6 || len(setup.Profiles) != 1 {
		t.Fatal("missing new profile or identifier")
	}
	label := "sam-" + setup.ID[:6]
	if setup.Profiles[0].Label != label || setup.Profiles[0].Algorithm != algorithm {
		t.Fatal("profile label or algorithm mismatch")
	}
	u, err := url.Parse(setup.URI)
	if err != nil || u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/MFA Lab:"+label {
		t.Fatal("bad provisioning URI")
	}
	q := u.Query()
	if q.Get("issuer") != issuer || q.Get("algorithm") != algorithm ||
		q.Get("digits") != "6" || q.Get("period") != "30" || q.Get("secret") != setup.Secret {
		t.Fatal("provisioning settings mismatch")
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil || len(key) != keyBytes {
		t.Fatalf("expected a %d-byte key encoded as Base32", keyBytes)
	}
	read := command{Op: "window", ID: setup.ID}
	token := invoke(t, &e, start, read, "window").Window
	expected := calculate(algorithm, key, start/period)
	if token.Secret != setup.Secret || token.KeyBits != keyBytes*8 ||
		token.Code != expected.code || len(token.Code) != 6 || token.Used || token.Blocked ||
		token.DigestHex != fmt.Sprintf("%X", expected.digest) || token.CounterHex != fmt.Sprintf("%016X", start/period) ||
		token.Offset != expected.offset || token.Value != expected.value {
		t.Fatal("provisioning and current window disagree")
	}
	submit := command{Op: "verify", ID: setup.ID, Code: token.Code}
	ok := invoke(t, &e, start+8, submit, "enrolled")
	if !ok.OK || ok.Profiles[0].Status != "active" {
		t.Fatal("enrollment failed")
	}
	used := invoke(t, &e, start+9, read, "window").Window
	if !used.Used || used.Blocked || used.Code != token.Code || used.Secret != setup.Secret {
		t.Fatal("accepted interval must keep the same key and code and be marked used")
	}
	replay := invoke(t, &e, start+10, submit, "replay")
	if replay.OK || replay.Profiles[0].Failures != 1 {
		t.Fatal("replay was accepted or not counted")
	}
	step := start/period + 1
	submit.Code = calculate(algorithm, key, step).code
	fresh := invoke(t, &e, start+30, read, "window")
	if fresh.Window.Secret != setup.Secret || fresh.Window.Used || fresh.Window.Blocked ||
		fresh.Window.Code != submit.Code || fresh.Profiles[0].Failures != 1 {
		t.Fatal("new interval should retain the key and failure count but show an unused code")
	}
	// Adjacent intervals can occasionally produce the same six digits.
	if submit.Code != token.Code {
		next := invoke(t, &e, start+30, submit, "accepted")
		if next.Profiles[0].Failures != 0 {
			t.Fatal("successful authentication should clear failures")
		}
	}
	state := e.call(`{"op":"state"}`, start+30)
	for _, sensitive := range []string{setup.Secret, setup.URI, token.DigestHex, `"secret":`, `"uri":`, `"code":`, `"key":`, `"window":`, `"events":`, `"digestHex":`} {
		if strings.Contains(state, sensitive) {
			t.Fatal("state included provisioning or code data")
		}
	}
}

func TestAlgorithmBoundToProfile(t *testing.T) {
	var e engine
	invoke(t, &e, start, command{Op: "create", Name: "sam", Algorithm: "SHA512"}, "error")
	a := invoke(t, &e, start, command{Op: "create", Name: "sam"}, "created")
	b := invoke(t, &e, start, command{Op: "create", Name: "pat", Algorithm: "SHA256"}, "created")

	// Use fixed keys so the alternate algorithm never coincidentally matches
	// one of the three allowed intervals for this test.
	for i, test := range []struct {
		id, algorithm, other, key string
	}{
		{a.ID, "SHA1", "SHA256", vectorKey[:20]},
		{b.ID, "SHA256", "SHA1", vectorKey},
	} {
		clear(e.profiles[i].key[:])
		copy(e.profiles[i].key[:], test.key)
		otherCode := calculate(test.other, []byte(test.key), start/period).code
		rightCode := calculate(test.algorithm, []byte(test.key), start/period).code
		invoke(t, &e, start, command{Op: "window", ID: test.id, Algorithm: test.other}, "error")
		invoke(t, &e, start, command{Op: "verify", ID: test.id, Algorithm: test.other, Code: otherCode}, "error")
		invoke(t, &e, start, command{Op: "verify", ID: test.id, Code: otherCode}, "invalid")
		ok := invoke(t, &e, start, command{Op: "verify", ID: test.id, Code: rightCode}, "enrolled")
		if ok.Profiles[i].Algorithm != test.algorithm || ok.Profiles[i].Failures != 0 {
			t.Fatal("verification changed the algorithm or retained failures")
		}
	}
}

func TestLiveCalculationIsReadOnly(t *testing.T) {
	// RFC 6238 Appendix B at 59 seconds uses counter 1. RFC 4226
	// Appendix D publishes the intermediate HMAC and 31-bit value.
	var e engine
	r := invoke(t, &e, 30, command{Op: "create", Name: "sam"}, "created")
	copy(e.profiles[0].secretKey(), vectorKey[:20])
	read := command{Op: "window", ID: r.ID}
	want := timeWindow{
		Secret:   "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
		KeyBits:  160,
		Interval: 1, Code: "287082", CounterHex: "0000000000000001",
		DigestHex: "75A48A19D4CBE100644E8AC1397EEA747A2D33AB",
		Offset:    11, Value: 1094287082,
	}
	invoke(t, &e, 30, command{Op: "code", ID: r.ID}, "error")
	invoke(t, &e, 30, command{Op: "verify", ID: r.ID, Code: "000000"}, "invalid")
	for now := int64(30); now < 60; now++ {
		view := invoke(t, &e, now, read, "window")
		if *view.Window != want || view.Profiles[0].Status != "pending" || view.Profiles[0].Failures != 1 {
			t.Fatal("a live calculation changed the pending profile, attempt count or RFC result")
		}
	}
	enrolled := invoke(t, &e, 59, command{Op: "verify", ID: r.ID, Code: want.Code}, "enrolled")
	if enrolled.Profiles[0].Failures != 0 {
		t.Fatal("registration did not reset failures")
	}
	want.Used = true
	if *invoke(t, &e, 59, read, "window").Window != want {
		t.Fatal("consuming a code must change only its used status")
	}
	next := invoke(t, &e, 60, read, "window").Window
	if next.Interval != 2 || next.Code != "359152" || next.Used || next.Blocked {
		t.Fatal("new window must reflect the next RFC code exactly at rollover")
	}
}

func TestUsedAndBlockedAreDistinct(t *testing.T) {
	for _, used := range []bool{false, true} {
		var e engine
		r := invoke(t, &e, start, command{Op: "create", Name: "sam", Algorithm: "SHA256"}, "created")
		copy(e.profiles[0].secretKey(), vectorKey)
		read := command{Op: "window", ID: r.ID}
		submit := command{Op: "verify", ID: r.ID, Code: "211001"}
		want := "enrolled"
		if used {
			invoke(t, &e, start, submit, "enrolled")
			want = "accepted"
		}
		submit.Code = "267873"
		invoke(t, &e, start, submit, want)
		earlier := invoke(t, &e, start, read, "window").Window
		if earlier.Used != used || earlier.Blocked == used {
			t.Fatal("skipped intervals must be distinct from previously used intervals")
		}
		submit.Code = "211001"
		invoke(t, &e, start, submit, "replay")
		next := invoke(t, &e, start+30, read, "window").Window
		if !next.Used || next.Blocked {
			t.Fatal("a code accepted early must already be used at rollover")
		}
	}
}

func TestThreeConsecutiveFailuresDisableProfile(t *testing.T) {
	var e engine
	r := invoke(t, &e, start, command{Op: "create", Name: "sam", Algorithm: "SHA256"}, "created")
	copy(e.profiles[0].secretKey(), vectorKey)
	read := command{Op: "window", ID: r.ID}
	submit := command{Op: "verify", ID: r.ID, Code: "211001"}
	invoke(t, &e, start, submit, "enrolled")
	for i, result := range []string{"replay", "invalid", "disabled"} {
		if i == 1 {
			submit.Code = "000000"
		}
		response := invoke(t, &e, start, submit, result)
		if response.Profiles[0].Failures != i+1 {
			t.Fatal("each wrong or duplicate submission must count once")
		}
		if i < 2 {
			unmodified := invoke(t, &e, start, read, "window")
			if unmodified.Profiles[0].Failures != i+1 || !unmodified.Window.Used {
				t.Fatal("a live read must not reset or increment the failure counter")
			}
		}
	}
	if p := e.profiles[0]; p.Status != "disabled" || p.key != [32]byte{} || p.used != nil {
		t.Fatal("third failure must disable the profile and remove verification data")
	}
	invoke(t, &e, start+30, read, "disabled")
	submit.Code = "267873"
	invoke(t, &e, start+30, submit, "disabled")
}

func TestWindowAndReplay(t *testing.T) {
	for _, skew := range []int64{-2, -1, 0, 1, 2} {
		var e engine
		r := invoke(t, &e, start, command{Op: "create", Name: "sam", Algorithm: "SHA256"}, "created")
		copy(e.profiles[0].key[:], vectorKey)
		code := calculate("SHA256", []byte(vectorKey), start/period+skew).code
		submit := command{Op: "verify", ID: r.ID, Code: code}
		if skew < -1 || skew > 1 {
			invoke(t, &e, start, submit, "invalid")
		} else {
			invoke(t, &e, start, submit, "enrolled")
			invoke(t, &e, start, submit, "replay")
		}
	}
}

func TestFailureLimitAndProfileIsolation(t *testing.T) {
	var e engine
	a := invoke(t, &e, start, command{Op: "create", Name: "sam"}, "created")
	b := invoke(t, &e, start, command{Op: "create", Name: "pat"}, "created")
	if a.Secret == b.Secret || a.ID == b.ID {
		t.Fatal("profiles share secret or identifier")
	}
	for _, setup := range []reply{a, b, a} {
		view := invoke(t, &e, start, command{Op: "window", ID: setup.ID}, "window")
		if view.Window.Secret != setup.Secret {
			t.Fatal("window does not show the selected profile's key")
		}
	}
	for i, code := range []string{"abc123", "12345", " 123456"} {
		want := "invalid"
		if i == failureLimit-1 {
			want = "disabled"
		}
		r := invoke(t, &e, start, command{Op: "verify", ID: a.ID, Code: code}, want)
		if r.OK || r.Profiles[0].Failures != i+1 || r.Profiles[1].Failures != 0 {
			t.Fatal("unexpected counter")
		}
	}
	if e.profiles[0].key != [32]byte{} || e.profiles[0].Status != "disabled" {
		t.Fatal("expected disabled profile with key cleared")
	}
	invoke(t, &e, start, command{Op: "window", ID: a.ID}, "disabled")
	invoke(t, &e, start, command{Op: "verify", ID: a.ID, Code: "123456"}, "disabled")
	invoke(t, &e, start, command{Op: "window", ID: b.ID}, "window")
}

func TestResetCancelAndExpiry(t *testing.T) {
	var e engine
	newProfile := command{Op: "create", Name: "sam"}
	for _, action := range []string{"remove", "reset", "expire", "bad input at expiry"} {
		r := invoke(t, &e, start, newProfile, "created")
		p := e.profiles[0]
		now := start
		switch action {
		case "expire":
			now = r.Expires
			invoke(t, &e, now-1, command{Op: "window", ID: r.ID}, "window")
			invoke(t, &e, now, command{Op: "window", ID: r.ID}, "missing")
		case "bad input at expiry":
			now = r.Expires
			e.call("!", now)
		case "remove":
			invoke(t, &e, now, command{Op: "remove", ID: r.ID}, "removed")
		case "reset":
			invoke(t, &e, now, command{Op: "reset"}, "reset")
		}
		if len(e.profiles) != 0 || p.key != [32]byte{} || p.used != nil {
			t.Fatal("profile did not clear on " + action)
		}
		invoke(t, &e, now, command{Op: "window", ID: r.ID}, "missing")
	}
}

func TestValidation(t *testing.T) {
	var e engine
	oversize := strings.Repeat(" ", maxCommandBytes) + `{"op":"create","name":"demo"}`
	if !strings.Contains(e.call(oversize, start), `"result":"error"`) || len(e.profiles) != 0 {
		t.Fatal("oversized command should not create a profile")
	}
	for _, s := range []string{"", "1nine", "two words", "sam@example.com", "xx<", strings.Repeat("x", 21)} {
		invoke(t, &e, start, command{Op: "create", Name: s}, "error")
	}
	for _, s := range []string{`{"op":"create","name":"sam","secret":"abc"}`, `{"op":"create","name":"sam"}{}`, "null", "x"} {
		if !strings.Contains(e.call(s, start), `"result":"error"`) {
			t.Fatal("unexpected acceptance of bad input")
		}
	}
	for i := 0; i < profileLimit; i++ {
		name := fmt.Sprintf("sam_%d", i)
		invoke(t, &e, start, command{Op: "create", Name: name}, "created")
		invoke(t, &e, start, command{Op: "create", Name: strings.ToUpper(name)}, "error")
	}
	invoke(t, &e, start, command{Op: "create", Name: "another"}, "error")
}

func TestConcurrentVerification(t *testing.T) {
	var e engine
	r := invoke(t, &e, start, command{Op: "create", Name: "sam"}, "created")
	token := invoke(t, &e, start, command{Op: "window", ID: r.ID}, "window").Window
	raw, _ := json.Marshal(command{Op: "verify", ID: r.ID, Code: token.Code})
	var wg sync.WaitGroup
	results := make(chan string, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- e.call(string(raw), start)
		}()
	}
	wg.Wait()
	close(results)
	seen := make(map[string]int)
	for raw := range results {
		var response reply
		if err := json.Unmarshal([]byte(raw), &response); err != nil {
			t.Fatal(err)
		}
		seen[response.Result]++
	}
	if seen["enrolled"] != 1 || seen["replay"] != 1 {
		t.Fatal("concurrent uses did not produce exactly one acceptance")
	}
}
