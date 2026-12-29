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
			n, _ := truncate(test.algorithm, []byte(test.key), v.unix/period)
			code, _ := totp(test.algorithm, []byte(test.key), v.unix/period)
			if n%100_000_000 != test.want || code != fmt.Sprintf("%06d", test.want%1_000_000) {
				t.Errorf("RFC %s vector failed at %d", test.algorithm, v.unix)
			}
		}
	}
	code, offset := totp("SHA256", []byte(vectorKey), start/period)
	next, _ := totp("SHA256", []byte(vectorKey), start/period+1)
	if code != "211001" || offset != 9 || next != "267873" {
		t.Fatal("unexpected result for the video timeline")
	}
}

func invoke(t *testing.T, e *engine, at int64, c command, result string) reply {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var r reply
	if err := json.Unmarshal([]byte(e.call(string(raw), at)), &r); err != nil {
		t.Fatal(err)
	}
	if r.Result != result {
		t.Fatalf("expected %q, got %q", result, r.Result)
	}
	if r.Now != at || r.Expires != (at/3600+1)*3600 || r.Profiles == nil {
		t.Fatal("incorrect clock or missing array")
	}
	return r
}

func TestEnrollmentAndRedaction(t *testing.T) {
	for _, test := range []struct {
		name, requested, algorithm string
		keyBytes                   int
	}{
		{"default", "", "SHA1", 20},
		{"Microsoft", "SHA1", "SHA1", 20},
		{"video", "SHA256", "SHA256", 32},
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
	if err != nil || u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/"+issuer+":"+label {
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
	token := invoke(t, &e, start, command{Op: "code", ID: setup.ID}, "code")
	expected, _ := totp(algorithm, key, start/period)
	if token.Code != expected || len(token.Code) != 6 {
		t.Fatal("provisioning and simulator disagree")
	}
	submit := command{Op: "verify", ID: setup.ID, Code: token.Code}
	ok := invoke(t, &e, start+8, submit, "enrolled")
	if !ok.OK || ok.Profiles[0].Status != "active" {
		t.Fatal("enrollment failed")
	}
	replay := invoke(t, &e, start+10, submit, "replay")
	if replay.OK || replay.Profiles[0].Failures != 1 {
		t.Fatal("replay was accepted or not counted")
	}
	step := start/period + 1
	submit.Code, _ = totp(algorithm, key, step)
	// Simulate only distinct adjacent codes for this randomized test.
	if submit.Code != token.Code {
		next := invoke(t, &e, start+30, submit, "accepted")
		if next.Profiles[0].Failures != 0 {
			t.Fatal("successful authentication should clear failures")
		}
	}
	state := e.call(`{"op":"state"}`, start+30)
	for _, sensitive := range []string{setup.Secret, setup.URI, `"secret":`, `"uri":`, `"code":`, `"key":`} {
		if strings.Contains(state, sensitive) {
			t.Fatal("state included provisioning or code data")
		}
	}
	checks := make(map[int]bool)
	for _, evt := range replay.Profiles[0].Events {
		if evt.At/period != evt.Interval {
			t.Fatal("interval does not match event time")
		}
		// Numeric timestamps, counters and random references can contain any digits.
		detail := strings.ReplaceAll(evt.Detail, replay.Profiles[0].KeyID, "")
		for _, field := range strings.Fields(evt.Title + " " + detail) {
			if strings.Trim(field, ".,") == token.Code {
				t.Fatal("log contained submitted code")
			}
		}
		checks[evt.Check] = true
	}
	for i := 1; i <= 8; i++ {
		if !checks[i] {
			t.Errorf("missing check %d", i)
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
		otherCode, _ := totp(test.other, []byte(test.key), start/period)
		rightCode, _ := totp(test.algorithm, []byte(test.key), start/period)
		invoke(t, &e, start, command{Op: "code", ID: test.id, Algorithm: test.other}, "error")
		invoke(t, &e, start, command{Op: "verify", ID: test.id, Algorithm: test.other, Code: otherCode}, "error")
		invoke(t, &e, start, command{Op: "verify", ID: test.id, Code: otherCode}, "invalid")
		ok := invoke(t, &e, start, command{Op: "verify", ID: test.id, Code: rightCode}, "enrolled")
		if ok.Profiles[i].Algorithm != test.algorithm || ok.Profiles[i].Failures != 0 {
			t.Fatal("verification changed the algorithm or retained failures")
		}
	}
}

func TestWindowAndReplay(t *testing.T) {
	for _, skew := range []int64{-2, -1, 0, 1, 2} {
		var e engine
		r := invoke(t, &e, start, command{Op: "create", Name: "sam", Algorithm: "SHA256"}, "created")
		copy(e.profiles[0].key[:], vectorKey)
		code, _ := totp("SHA256", []byte(vectorKey), start/period+skew)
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
	if a.Secret == b.Secret || a.ID == b.ID || a.Profiles[0].KeyID == b.Profiles[1].KeyID {
		t.Fatal("profiles share secret or identifier")
	}
	for i, code := range []string{"abc123", "12345", " 123456", "", "too-long"} {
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
	invoke(t, &e, start, command{Op: "code", ID: a.ID}, "disabled")
	invoke(t, &e, start, command{Op: "verify", ID: a.ID, Code: "123456"}, "disabled")
	invoke(t, &e, start, command{Op: "code", ID: b.ID}, "code")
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
			invoke(t, &e, now-1, command{Op: "code", ID: r.ID}, "code")
			invoke(t, &e, now, command{Op: "code", ID: r.ID}, "missing")
		case "bad input at expiry":
			now = r.Expires
			e.call("!", now)
		case "remove":
			invoke(t, &e, now, command{Op: "remove", ID: r.ID}, "removed")
		case "reset":
			invoke(t, &e, now, command{Op: "reset"}, "reset")
		}
		if len(e.profiles) != 0 || p.key != [32]byte{} || p.Events != nil {
			t.Fatal("profile did not clear on " + action)
		}
		invoke(t, &e, now, command{Op: "code", ID: r.ID}, "missing")
	}
}

func TestValidation(t *testing.T) {
	var e engine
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
	token := invoke(t, &e, start, command{Op: "code", ID: r.ID}, "code")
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
