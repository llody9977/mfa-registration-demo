# Security policy

## Report a problem privately

Use [Report a vulnerability](https://github.com/llody9977/mfa-registration-demo/security/advisories/new) for security issues affecting the current version of MFA Lab on GitHub Pages or the `main` branch.

Describe the affected page or file, the behaviour you expected, what happened and the impact. Include the browser and app versions if relevant. Use a disposable profile and omit QR codes, secret keys, one-time codes and personal details. Keep sensitive reports out of public issues and pull requests.

## What the demo exposes

The lab deliberately displays the selected profile's secret key and expected code. They exist only to explain TOTP. Never use these keys to secure an account or enter a code from a real account.

The browser runs both setup and verification. Profiles clear on reload or at the hour change. A suspended tab checks expiry when it resumes. Remove the matching entry from your phone separately.

Report unexpected transmission of demo data, exposure across profiles or persistence beyond these limits. Clearing a profile removes it from the lab but cannot erase copies already made outside the tab.
