# MFA Lab

[![Security scan status](https://github.com/llody9977/mfa-registration-demo/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/llody9977/mfa-registration-demo/actions/workflows/security.yml?query=branch%3Amain "Inspect security scans or run a new scan")
[![Tests and Pages deployment status](https://github.com/llody9977/mfa-registration-demo/actions/workflows/pages.yml/badge.svg?branch=main)](https://github.com/llody9977/mfa-registration-demo/actions/workflows/pages.yml?query=branch%3Amain "Review tests and deployment logs")

[Open MFA Lab](https://llody9977.github.io/mfa-registration-demo/) · [Report a vulnerability privately](https://github.com/llody9977/mfa-registration-demo/security/advisories/new)

See how an authenticator and a verifier independently calculate the same time-based one-time password (TOTP). Compare the six digits on your phone with the live code in the browser. You can watch the entire calculation without entering a code.

**For learning only.** Use a made-up name. Never use a real password, secret key or code from another account. This lab shows the full secret key, expected code and intermediate values for the selected disposable profile. A production verifier must keep them private.

## Try it

1. Choose **Microsoft Authenticator** for SHA-1 or **Google Authenticator** for SHA-256 (SHA-2), enter a demo name and select **Register profile**.
2. Scan the new QR code or enter the secret key manually. In Microsoft Authenticator, choose **Other account**. In Google Authenticator, choose **Scan a QR code**. Find the **MFA Lab** entry with the matching name and suffix.
3. Compare the codes. The live view shows the current UTC window, Unix time, interval number, secret key and calculation. Watching the code does not use it or count as an attempt.
4. To register the profile, submit its code once with **Verify & register**. **Unused** changes to **Used** when the current code is accepted. Try submitting it again to see a rejected replay. The next interval starts with a fresh code.
5. Select a registered profile to return to its live calculation. **Remove profile** clears its data. Remove any matching entry on your phone separately.

## Which setup should I use?

| Setup | Algorithm | Random key | Code | Interval |
| --- | --- | --- | --- | --- |
| Microsoft Authenticator or a SHA-1-compatible app (default) | HMAC-SHA-1 | 160 bits (20 bytes) | 6 digits | 30 seconds |
| Google Authenticator or a SHA-2-compatible app (SHA-256) | HMAC-SHA-256 | 256 bits (32 bytes) | 6 digits | 30 seconds |

**Tested on iPhone at release (29 Dec 2026).** Google Authenticator worked with HMAC-SHA-256 and was backward compatible with HMAC-SHA-1. Microsoft Authenticator matched this demo’s codes only with HMAC-SHA-1. These results apply to the tested apps and may vary by platform or version.

Each profile uses one algorithm. For manual entry, use the account label and secret key shown on screen, select time-based mode and match the settings above. If the app has no manual option for SHA-256, scan the QR code with an app that supports it. Every registration gets a fresh key. An old phone entry keeps its previous key after a reset.

The default uses HMAC-SHA-1 for compatibility. [NIST recommends transitioning away from SHA-1](https://csrc.nist.gov/projects/hash-functions/nist-policy-on-hash-functions).

## What changes every 30 seconds?

1. Divide the Unix timestamp by 30 and round down. The same instant gives the same interval in every time zone.
2. Encode that interval as eight bytes, most significant byte first. Compute HMAC with the shared secret key and the encoded interval. The QR code, manual entry and live calculation show the same key in Base32. HMAC uses the original key bytes.
3. Read the final four bits of the HMAC result as an offset from zero. Select four bytes from there, clear the most significant bit and read the remaining 31 bits as an integer.
4. Keep the last six decimal digits, adding leading zeros if needed.

The Go engine uses one calculation for the live display and verification. See [RFC 6238, sections 4 and 5](https://www.rfc-editor.org/rfc/rfc6238.html#section-4) and [RFC 4226, section 5.3](https://www.rfc-editor.org/rfc/rfc4226.html#section-5.3).

## Verification rules

- **Single use.** Only a newer interval can succeed after a match. A previously accepted interval shows **Used**. An interval skipped because the verifier already accepted a later one shows **Blocked**.
- **Failed attempts.** Three consecutive failed checks, including replays, disable the profile and clear the key. A successful check resets the count. Changing intervals does not. Remove a disabled profile and register again.
- **Clock differences.** The verifier allows one 30-second interval on either side of the current one. The live panel shows only the current interval.
- **Hourly reset.** Profiles clear on reload or at the top of the next hour. A suspended tab clears expired state when it resumes or before handling a command. Each tab supports up to 12 profiles.

[NIST SP 800-63B-4, section 3.1.4.2](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#single-factor-otp-verifiers) covers the verifier, including single use and rate limiting for short OTPs. [Section 3.2.2](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#throttle) sets a general upper bound of 100 consecutive failures and allows stricter limits. Three is a teaching choice for this lab. The lab makes no claim of NIST compliance.

## What runs where

GitHub Pages serves static files. The browser loads the [Go engine](engine.go) compiled to WebAssembly through a [small bridge](main_js.go). The [interface](web/app.js) renders QR codes locally. Profiles and keys live in this tab. No codes or keys are sent to a verification service or stored in a history. The lab cannot establish possession of an independent device.

## Security and maintenance

Select a badge to inspect the latest runs on `main`. **Security scan** passes when CodeQL and the Go vulnerability check succeed and GitHub reports no open code scanning or Dependabot alerts at the time of the check. **Tests and Pages** links to test results and deployment logs.

Maintainers can [review alerts](https://github.com/llody9977/mfa-registration-demo/security) and [run a new scan](https://github.com/llody9977/mfa-registration-demo/actions/workflows/security.yml). GitHub monitors secrets separately. Follow the [security policy](SECURITY.md) and keep keys, QR codes and authentication codes out of public reports.

- [Security checks](.github/workflows/security.yml) run on pushes and pull requests to `main` and daily at 02:17 Singapore time (18:17 UTC). CodeQL checks Go, JavaScript and workflow files. The Go vulnerability check uses the WebAssembly target. Pull requests also get a dependency review.
- [Dependabot](.github/dependabot.yml) checks Go modules and GitHub Actions for version updates weekly. Review changes before merging. The bundled QR library needs a separate review when updating its pinned file, license and integrity hash.
- The [Pages workflow](.github/workflows/pages.yml) tests the packaged site on pull requests. Only `main` can publish. Only the deployment job can write to Pages.

## Test and run locally

Use Go 1.24 or newer. No third-party Go modules are needed. From the project root, run these commands in a POSIX shell. Python 3 serves the static files for local testing.

```sh
go test ./...
GOOS=js GOARCH=wasm go build -trimpath -o web/demo.wasm .
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" web/
python3 -m http.server 8080 --bind 127.0.0.1 --directory web
```

Open [http://127.0.0.1:8080/](http://127.0.0.1:8080/). Use the WebAssembly runtime from the same Go release as the compiler. The [tests](engine_test.go) cover the RFC 6238 SHA-1 and SHA-256 vectors, algorithm selection, enrollment, replay and concurrent verification, failure limits, profile isolation, live calculations, state redaction and expiry. After building, run `node tests/site.cjs web` with Node.js 22 or newer to check the [packaged demo](tests/site.cjs).

## Third-party notices

- [QR Code Generator v2.0.4](https://github.com/kazuhikoarase/qrcode-generator) by Kazuhiko Arase, [MIT license](web/vendor/qr-LICENSE.txt).
- [Go](https://go.dev/) runtime and WebAssembly support, [BSD 3-Clause license](https://go.dev/LICENSE).
