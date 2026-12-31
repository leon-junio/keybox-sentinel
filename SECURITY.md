# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public issue for security problems.

Reports that matter most here:

- a way to make `scripts/keybox_verify.py` report `RESULT: OK` for a keybox that is revoked, expired, mismatched or not chained to an official Google root;
- command or shell injection in the scripts, the adb helper or the opencode plugin;
- anything that leaks private key material into logs or output.

## Out of scope

- Keyboxes published by third-party sources. This repository never stores keyboxes or private keys; report leaked keys to the source that published them.
