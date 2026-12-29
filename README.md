# Harbor Pay MFA Lab

[Open the demo](https://llody9977.github.io/mfa-registration-demo/)

Register a disposable authenticator and inspect how a time-based one-time password (TOTP) is verified. Try submitting the same code twice to see why matching digits can still be rejected.

**For learning only.** Use a made-up name. Never enter a real password, setup key or code from another account. This lab demonstrates the authenticator step of multi-factor authentication (MFA). It has no real accounts or access controls.

## Try it

1. Enter a demo name such as `sam` and choose **Register profile**.
2. Choose **Fill with simulator**, or scan the QR code with an authenticator that supports HMAC-SHA-256. For manual setup, select time-based mode, SHA-256, six digits and 30-second intervals. Apps that always use SHA-1 will generate different codes.
3. Choose **Verify & register**. Expand an activity entry to see the time, interval number, key reference and decision. Filter by any of the eight checks from the accompanying video.
4. Submit that same code again before the interval ends. The log shows the match and the rejected replay. Wait for a fresh code to try again.
5. Choose **All profiles** to switch profiles. **Remove profile** clears its data. Delete the demo entry separately from any phone you paired.

## What runs where

GitHub Pages serves static files. The browser loads a [Go engine](engine.go) compiled to WebAssembly through [a small bridge](main_js.go). The [interface](web/app.js) renders the QR code locally and calls the engine directly. No registration details or codes are sent to a verification service.

Each profile gets a new 32-byte random key. The QR code and manual entry provide the same key. Setup details disappear on enrollment. The activity log uses an independent key reference and omits secrets, digests and entered codes. The simulator and verifier share the same browser memory and clock, so the lab cannot establish possession of an independent device.

## Demo limits

- **Hourly reset.** All profiles, keys and logs clear on reload or at the top of the next hour according to the browser clock. A suspended tab clears expired state on resuming or before processing a new command. Nothing is saved in browser storage.
- **Verification.** The verifier allows one 30-second interval in either direction for clock drift and entry delay. It accepts only intervals newer than the last successful one. Five consecutive failed submissions, including replays, disable the profile. Remove it and register again.
- **Capacity.** Each tab supports 12 profiles and 256 events per profile. The log preserves the four initial setup events and the most recent activity.

These are lab settings. The eight checks organize the single-factor OTP provisions of [NIST SP 800-63B-4, July 2025, sections 3.1.4.1 and 3.1.4.2](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#single-factor-otp). The lab makes no claim of NIST compliance. See also [rate limiting in section 3.2.2](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#throttle), [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html) and [RFC 4226, section 5.3](https://www.rfc-editor.org/rfc/rfc4226.html#section-5.3).

## Test and run locally

Use Go 1.24 or newer. No third-party Go modules are needed. From the project root, run these commands in a POSIX shell. Python 3 serves the static files for local testing.

```sh
go test ./...
GOOS=js GOARCH=wasm go build -trimpath -o web/demo.wasm .
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" web/
python3 -m http.server 8080 --bind 127.0.0.1 --directory web
```

Open [http://127.0.0.1:8080/](http://127.0.0.1:8080/). Use the WebAssembly runtime from the same Go release as the compiler. The [tests](engine_test.go) cover the RFC 6238 SHA-256 vectors, enrollment, replay and concurrent verification, failure limits, profile isolation, log redaction and expiry.

## Third-party notices

- [QR Code Generator v2.0.4](https://github.com/kazuhikoarase/qrcode-generator) by Kazuhiko Arase, [MIT license](web/qr-LICENSE.txt).
- [Go](https://go.dev/) runtime and WebAssembly support, [BSD 3-Clause license](https://go.dev/LICENSE).
