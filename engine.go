// This is an in-tab teaching model. The simulated authenticator and verifier
// share a process and a clock. It must never be used as an access control.
package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net/url"
	"strings"
	"sync"
)

const (
	period       = 30
	failureLimit = 5
	profileLimit = 12
	eventLimit   = 256
	issuer       = "Harbor Pay Demo"
)

// These keys are the algorithm names used in otpauth URIs. Each profile
// binds one at creation. SHA-1 is used only inside HMAC for compatibility.
var algorithms = map[string]struct {
	name    string
	size    int
	newHash func() hash.Hash
}{
	"SHA1":   {"SHA-1", sha1.Size, sha1.New},
	"SHA256": {"SHA-256", sha256.Size, sha256.New},
}

type command struct {
	Op        string `json:"op"`
	ID        string `json:"id"`
	Name      string `json:"name"`
	Code      string `json:"code"`
	Algorithm string `json:"algorithm,omitempty"`
}

type event struct {
	At       int64  `json:"at"`
	Interval int64  `json:"interval"`
	Check    int    `json:"check"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Outcome  string `json:"outcome"`
}

// Only the public fields are serialized, never the seed or verifier state.
type profile struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Label     string  `json:"label"`
	Algorithm string  `json:"algorithm"`
	KeyID     string  `json:"keyId"`
	Status    string  `json:"status"`
	Created   int64   `json:"created"`
	Failures  int     `json:"failures"`
	Events    []event `json:"events"`

	key  [sha256.Size]byte
	last int64
}

func (p *profile) secretKey() []byte {
	return p.key[:algorithms[p.Algorithm].size]
}

type reply struct {
	OK       bool       `json:"ok"`
	Result   string     `json:"result"`
	Message  string     `json:"message"`
	Now      int64      `json:"now"`
	Expires  int64      `json:"expires"`
	Profiles []*profile `json:"profiles"`
	ID       string     `json:"id,omitempty"`
	Secret   string     `json:"secret,omitempty"`
	URI      string     `json:"uri,omitempty"`
	Code     string     `json:"code,omitempty"`
}

type engine struct {
	mu       sync.Mutex
	expires  int64
	profiles []*profile
}

func (r *reply) finish(ok bool, result, message string) {
	r.OK, r.Result, r.Message = ok, result, message
}

func (e *engine) clear() {
	for _, p := range e.profiles {
		*p = profile{}
	}
	e.profiles = []*profile{}
}

// The page also schedules a state request at the hour. Every command, even
// malformed input, checks the clock first in case the browser suspended the tab.
// Expire on an hour change in either direction, including clock rollback.
func (e *engine) call(raw string, now int64) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	deadline := now - now%3600 + 3600
	if e.expires != deadline {
		e.clear()
		e.expires = deadline
	}
	r := reply{Now: now, Expires: deadline}
	var c command
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) > 512 || d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
		r.finish(false, "error", "Invalid demo command.")
	} else {
		e.run(c, &r)
	}
	r.Profiles = e.profiles
	b, err := json.Marshal(r)
	if err != nil {
		panic(err) // The response contains only JSON-safe fields.
	}
	return string(b)
}

func (e *engine) run(c command, r *reply) {
	if c.Op != "create" && c.Algorithm != "" {
		r.finish(false, "error", "Choose the algorithm when creating a profile.")
		return
	}
	switch c.Op {
	case "state":
		r.finish(true, "state", "Demo ready.")
		return
	case "reset":
		e.clear()
		r.finish(true, "reset", "Demo profiles and activity cleared.")
		return
	case "create":
		e.create(c.Name, c.Algorithm, r)
		return
	case "remove", "verify", "code":
	default:
		r.finish(false, "error", "Unknown demo command.")
		return
	}
	for i, p := range e.profiles {
		if p.ID != c.ID {
			continue
		}
		if c.Op == "remove" {
			*p = profile{}
			e.profiles = append(e.profiles[:i], e.profiles[i+1:]...)
			r.finish(true, "removed", "Profile and activity removed.")
		} else if p.Status == "disabled" {
			r.finish(false, "disabled", "Remove this profile and register a new one.")
		} else if c.Op == "code" {
			r.Code, _ = totp(p.Algorithm, p.secretKey(), r.Now/period)
			r.finish(true, "code", "Code from the local simulator.")
		} else {
			p.verify(c.Code, r)
		}
		return
	}
	r.finish(false, "missing", "This profile expired or was removed.")
}

func validName(s string) bool {
	if len(s) < 1 || len(s) > 20 {
		return false
	}
	for i, c := range s {
		letter := 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z'
		if !letter && (i == 0 || !(c >= '0' && c <= '9' || c == '_' || c == '-')) {
			return false
		}
	}
	return true
}

func (e *engine) create(name, algorithm string, r *reply) {
	if algorithm == "" {
		algorithm = "SHA1"
	}
	spec, ok := algorithms[algorithm]
	if !ok {
		r.finish(false, "error", "Choose a supported authenticator setting.")
		return
	}
	if !validName(name) {
		r.finish(false, "error", "Use 1–20 letters, digits, hyphens or underscores. Start with a letter.")
		return
	}
	if len(e.profiles) >= profileLimit {
		r.finish(false, "error", "Remove a profile first. The demo holds up to 12 profiles.")
		return
	}
	for _, existing := range e.profiles {
		if strings.EqualFold(existing.Name, name) {
			r.finish(false, "error", "Choose another demo name or remove the existing profile.")
			return
		}
	}
	var ids [16]byte
	rand.Read(ids[:])
	p := &profile{
		ID:        hex.EncodeToString(ids[:10]),
		KeyID:     "key-" + hex.EncodeToString(ids[10:]),
		Name:      name,
		Algorithm: algorithm,
		Status:    "pending",
		Created:   r.Now,
		last:      -1,
	}
	// A new suffix distinguishes a fresh registration from an expired entry
	// with the same name on a phone. It contains no secret material.
	p.Label = name + "-" + p.ID[:6]
	rand.Read(p.secretKey())
	p.log(r.Now, 1, "Secret key created", fmt.Sprintf("Generated %d random bytes for this demo profile. Reference %s is independent of the secret.", spec.size, p.KeyID), "pass")
	p.log(r.Now, 1, "Setup ready", "The QR code and the Base32 text carry the same secret key. Verification is required to finish registration.", "info")
	p.log(r.Now, 2, "Key access in the demo", "The key stays in this tab. The simulator and verifier share memory. A real service would restrict access to the verifier.", "info")
	p.log(r.Now, 3, "Code settings", "HMAC-"+spec.name+", 6 digits and 30 seconds per interval. The app and verifier must use the same settings.", "info")
	e.profiles = append(e.profiles, p)
	r.ID = p.ID
	r.Secret = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(p.secretKey())
	label := url.PathEscape(issuer)
	r.URI = "otpauth://totp/" + label + ":" + p.Label + "?secret=" + r.Secret +
		"&issuer=" + label + "&algorithm=" + p.Algorithm + "&digits=6&period=30"
	r.finish(true, "created", "Enter a code to complete registration.")
}

func (p *profile) log(now int64, check int, title, detail, outcome string) {
	if len(p.Events) == eventLimit {
		// Retain the setup entries and the most recent verification activity.
		copy(p.Events[4:], p.Events[5:])
		p.Events = p.Events[:eventLimit-1]
	}
	p.Events = append(p.Events, event{now, now / period, check, title, detail, outcome})
}

// RFC 6238 §4.2 with RFC 4226 §5.3 dynamic truncation.
func truncate(algorithm string, key []byte, step int64) (uint32, int) {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(algorithms[algorithm].newHash, key)
	mac.Write(counter[:])
	digest := mac.Sum(nil)
	offset := int(digest[len(digest)-1] & 15)
	value := binary.BigEndian.Uint32(digest[offset:]) & 0x7fffffff
	return value, offset
}

func totp(algorithm string, key []byte, step int64) (string, int) {
	value, offset := truncate(algorithm, key, step)
	return fmt.Sprintf("%06d", value%1_000_000), offset
}

func (p *profile) reject(r *reply, reason, message string) {
	p.Failures++
	if p.Failures >= failureLimit {
		p.Status = "disabled"
		clear(p.key[:])
		message = "Five consecutive failures. Remove this profile and register a new one."
		p.log(r.Now, 7, "Authenticator disabled", message, "fail")
		r.finish(false, "disabled", message)
		return
	}
	p.log(r.Now, 7, "Failure counted", fmt.Sprintf("%d of %d consecutive failures for this profile.", p.Failures, failureLimit), "fail")
	r.finish(false, reason, message)
}

// The whole check and update runs under the engine lock. An accepted
// interval advances a high-water mark, preventing earlier codes from being
// used after a newer one. A clock reset cannot revive an accepted step.
func (p *profile) verify(submitted string, r *reply) {
	now, step := r.Now, r.Now/period
	p.log(now, 5, "Local submission", "The code went directly to the verifier in this tab. A real server would need an authenticated, encrypted channel.", "info")
	if len(submitted) != 6 || strings.Trim(submitted, "0123456789") != "" {
		p.reject(r, "invalid", "Enter exactly six digits.")
		return
	}
	p.log(now, 4, "Time input", fmt.Sprintf("Unix time %d ÷ 30, rounded down = interval %d.", now, step), "info")
	p.log(now, 6, "Acceptance window", fmt.Sprintf("Check intervals %d to %d. This demo allows one step either side for clock drift and entry delay.", step-1, step+1), "info")
	p.log(now, 2, "Key selected", "Use "+p.KeyID+" for this profile. The reference is not the secret key.", "info")
	matched, offset := int64(-1), 0
	for _, candidate := range []int64{step, step - 1, step + 1} {
		want, pos := totp(p.Algorithm, p.secretKey(), candidate)
		// During a rare collision prefer an already consumed interval.
		// A second submission cannot bypass single use via a neighboring match.
		if subtle.ConstantTimeCompare([]byte(want), []byte(submitted)) == 1 &&
			(matched < 0 || candidate <= p.last) {
			matched, offset = candidate, pos
		}
	}
	hashName := algorithms[p.Algorithm].name
	p.log(now, 3, "Code calculation", "HMAC-"+hashName+" takes the secret key and each 8-byte interval number. The last four bits select four bytes. Keep 31 bits, then the last six decimal digits.", "info")
	if matched < 0 {
		p.log(now, 6, "No matching code", "None of the three intervals matched.", "fail")
		p.reject(r, "invalid", "Code did not match. Use a fresh code for "+p.Label+" ("+hashName+"). Check that both clocks are set automatically.")
		return
	}
	p.log(now, 6, "Code matched", fmt.Sprintf("Interval %d matched. Its four bytes start at offset %d, counting from zero.", matched, offset), "pass")
	if matched <= p.last {
		p.log(now, 8, "Replay rejected", fmt.Sprintf("Interval %d is not newer than the last accepted interval, %d.", matched, p.last), "fail")
		p.reject(r, "replay", "Wait for a new code. This interval or a newer one was already accepted.")
		return
	}
	p.last = matched
	p.Failures = 0
	p.log(now, 7, "Retry counter reset", "This profile now has zero consecutive failures.", "pass")
	p.log(now, 8, "Single use enforced", fmt.Sprintf("Accepted interval %d and marked it used in one operation.", matched), "pass")
	if p.Status == "pending" {
		p.Status = "active"
		p.log(now, 1, "Registration complete", "The code confirmed the new authenticator for this demo profile.", "pass")
		r.finish(true, "enrolled", "Authenticator registered.")
	} else {
		r.finish(true, "accepted", "Code accepted.")
	}
}
