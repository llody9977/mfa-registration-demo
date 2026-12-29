// This in-tab teaching model shows the verifier's expected code and live
// calculation. It must never be used as an access control.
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
	period          = 30
	failureLimit    = 3
	profileLimit    = 12
	maxCommandBytes = 512
	issuer          = "MFA Lab"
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

// Only a window request returns the live calculation. This teaching view
// shows the selected profile's disposable secret and expected code.
type timeWindow struct {
	Interval   int64  `json:"interval"`
	Secret     string `json:"secret"`
	KeyBits    int    `json:"keyBits"`
	Code       string `json:"code"`
	CounterHex string `json:"counterHex"`
	DigestHex  string `json:"digestHex"`
	Offset     int    `json:"offset"`
	Value      uint32 `json:"value"`
	Used       bool   `json:"used"`
	Blocked    bool   `json:"blocked"`
}

// Profile lists omit key bytes and replay history. The create and window
// commands return the selected secret separately for setup and comparison.
type profile struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Label     string `json:"label"`
	Algorithm string `json:"algorithm"`
	Status    string `json:"status"`
	Created   int64  `json:"created"`
	Failures  int    `json:"failures"`

	key  [sha256.Size]byte
	last int64
	// Remember only the accepted interval numbers until the hourly reset.
	// An earlier interval skipped due to clock drift was never actually used.
	used map[int64]bool
}

func (p *profile) secretKey() []byte {
	return p.key[:algorithms[p.Algorithm].size]
}

// The QR code, manual setup and live view show the same disposable key.
func (p *profile) encodedSecret() string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(p.secretKey())
}

type reply struct {
	OK           bool        `json:"ok"`
	Result       string      `json:"result"`
	Message      string      `json:"message"`
	Now          int64       `json:"now"`
	Expires      int64       `json:"expires"`
	Profiles     []*profile  `json:"profiles"`
	ID           string      `json:"id,omitempty"`
	Secret       string      `json:"secret,omitempty"`
	URI          string      `json:"uri,omitempty"`
	FailureLimit int         `json:"failureLimit"`
	Window       *timeWindow `json:"window,omitempty"`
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
	r := reply{Now: now, Expires: deadline, FailureLimit: failureLimit}
	var c command
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) > maxCommandBytes || d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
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
		r.finish(true, "reset", "Demo profiles cleared.")
		return
	case "create":
		e.create(c.Name, c.Algorithm, r)
		return
	case "remove", "verify", "window":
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
			r.finish(true, "removed", "Profile removed.")
		} else if p.Status == "disabled" {
			r.finish(false, "disabled", "Remove this profile and register a new one.")
		} else if c.Op == "window" {
			r.Window = p.currentWindow(r.Now / period)
			r.finish(true, "window", "Current code for comparison.")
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
	if _, ok := algorithms[algorithm]; !ok {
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
	var id [10]byte
	rand.Read(id[:])
	p := &profile{
		ID:        hex.EncodeToString(id[:]),
		Name:      name,
		Algorithm: algorithm,
		Status:    "pending",
		Created:   r.Now,
		last:      -1,
		used:      make(map[int64]bool),
	}
	// A new suffix distinguishes a fresh registration from an expired entry
	// with the same name on a phone. It contains no secret material.
	p.Label = name + "-" + p.ID[:6]
	rand.Read(p.secretKey())
	e.profiles = append(e.profiles, p)
	r.ID = p.ID
	r.Secret = p.encodedSecret()
	label := url.PathEscape(issuer)
	r.URI = "otpauth://totp/" + label + ":" + p.Label + "?secret=" + r.Secret +
		"&issuer=" + label + "&algorithm=" + p.Algorithm + "&digits=6&period=30"
	r.finish(true, "created", "Compare the codes or enter one to complete registration.")
}

type calculation struct {
	counter [8]byte
	digest  []byte
	offset  int
	value   uint32
	code    string
}

// RFC 6238 section 4.2 with RFC 4226 section 5.3 dynamic truncation.
// The verifier and the read-only view use exactly the same calculation.
func calculate(algorithm string, key []byte, step int64) calculation {
	var c calculation
	binary.BigEndian.PutUint64(c.counter[:], uint64(step))
	mac := hmac.New(algorithms[algorithm].newHash, key)
	mac.Write(c.counter[:])
	c.digest = mac.Sum(nil)
	c.offset = int(c.digest[len(c.digest)-1] & 15)
	c.value = binary.BigEndian.Uint32(c.digest[c.offset:]) & 0x7fffffff
	c.code = fmt.Sprintf("%06d", c.value%1_000_000)
	return c
}

func (p *profile) currentWindow(step int64) *timeWindow {
	c := calculate(p.Algorithm, p.secretKey(), step)
	used := p.used[step]
	return &timeWindow{
		Interval:   step,
		Secret:     p.encodedSecret(),
		KeyBits:    8 * len(p.secretKey()),
		Code:       c.code,
		CounterHex: fmt.Sprintf("%X", c.counter),
		DigestHex:  fmt.Sprintf("%X", c.digest),
		Offset:     c.offset,
		Value:      c.value,
		Used:       used,
		Blocked:    !used && step < p.last,
	}
}

func (p *profile) reject(r *reply, reason, message string) {
	p.Failures++
	if p.Failures >= failureLimit {
		p.Status = "disabled"
		clear(p.key[:])
		p.used = nil
		message = fmt.Sprintf("Profile disabled after %d consecutive failures. Remove it and register a new one.", failureLimit)
		r.finish(false, "disabled", message)
		return
	}
	r.finish(false, reason, message)
}

// The whole check and update runs under the engine lock. An accepted
// interval advances a high-water mark, preventing earlier codes from being
// used after a newer one. A clock reset cannot revive an accepted step.
func (p *profile) verify(submitted string, r *reply) {
	step := r.Now / period
	if len(submitted) != 6 || strings.Trim(submitted, "0123456789") != "" {
		p.reject(r, "invalid", "Enter exactly six digits.")
		return
	}
	matched := int64(-1)
	for _, candidate := range []int64{step, step - 1, step + 1} {
		want := calculate(p.Algorithm, p.secretKey(), candidate).code
		// During a rare collision prefer an already consumed interval.
		// A second submission cannot bypass single use via a neighboring match.
		if subtle.ConstantTimeCompare([]byte(want), []byte(submitted)) == 1 &&
			(matched < 0 || candidate <= p.last) {
			matched = candidate
		}
	}
	if matched < 0 {
		hashName := algorithms[p.Algorithm].name
		p.reject(r, "invalid", "Code did not match. Use a fresh code for "+p.Label+" ("+hashName+"). Check that both clocks are set automatically.")
		return
	}
	if matched <= p.last {
		p.reject(r, "replay", "Wait for a new code. This interval or a newer one was already accepted.")
		return
	}
	p.last = matched
	p.used[matched] = true
	p.Failures = 0
	if p.Status == "pending" {
		p.Status = "active"
		r.finish(true, "enrolled", "Authenticator registered.")
	} else {
		r.finish(true, "accepted", "Code accepted.")
	}
}
