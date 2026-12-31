# keybox-sentinel

Android attestation keybox toolkit: **agent skill + opencode plugin + Python scripts + Java/adb integration test**.

It discovers public keyboxes, validates them against Google's live attestation roots and revocation list (CRL), dedupes/ranks the valid ones, packages them, and can push a verified `keybox.xml` to a connected Android device over adb.

> For personal/owned devices (TrickyStore, Play Integrity, TEE/KeyMint testing). Do not commit real keyboxes or private keys to this repository.

## Components

```
keybox-sentinel/
├── SKILL.md                    # agent skill (opencode / Claude / Codex)
├── sources.json                # declarative source endpoints and quirks
├── references/sources.md       # detailed source notes and decode snippets
├── scripts/
│   ├── keybox_verify.py        # CRL + roots + chain + validity + key-match
│   ├── keybox_fetch.py         # fetch/normalize catalogs, download files
│   ├── keybox_select.py        # verify/filter/dedupe/rank/zip + manifest
│   ├── keybox_report.py        # markdown report from JSON
│   └── push_keybox_adb.sh      # adb push/install/checksum helper
├── plugin/                     # opencode plugin tools: keybox_verify/fetch/select
├── java/                       # JUnit 5 + adb upload test
├── evals/                      # example skill test prompts
├── tests/                      # Python config and verifier tests
└── .gitignore
```

## Requirements

- Python 3.10+ (stdlib only for scripts) and `openssl` on PATH
- Java 17+ and Maven for the adb test
- `adb` on PATH (or set `ADB=/path/to/adb`) for device upload

## Quick start

Verify a keybox:

```bash
python3 scripts/keybox_verify.py keybox.xml
python3 scripts/keybox_verify.py --json keybox.xml
```

Fetch a catalog of candidates:

```bash
python3 scripts/keybox_fetch.py --sources evoker,lonix,lengkey --class rkp --limit 20 --out catalog.json
```

Download a candidate (optional SHA check):

```bash
python3 scripts/keybox_fetch.py --download https://evoker.qzz.io/keys/756e3ab0aec1a2fa.xml \
  --dest keybox.xml --expect-sha256 756e3ab0aec1a2fa249b3159579a14300b6fd1381165b94509047e16b2d29524
```

Verify several files and zip the passing ones:

```bash
python3 scripts/keybox_select.py --out keybox-validos.zip --count 10 --class rkp \
  keybox1.xml keybox2.xml keybox3.xml
```

Markdown summary:

```bash
python3 scripts/keybox_verify.py --json keybox.xml | python3 scripts/keybox_report.py
```

## adb upload / Java test

See [`java/README.md`](java/README.md). Short version:

```bash
cd java
KEYBOX_XML=/path/to/keybox.xml ANDROID_SERIAL=<serial> \
  RUN_ADB_UPLOAD_TEST=true mvn test
```

Without `RUN_ADB_UPLOAD_TEST=true`, the upload test is skipped (the adb availability test still skips cleanly when no device/tool is present).

Manual push helper:

```bash
scripts/push_keybox_adb.sh /path/to/keybox.xml [serial]
```

## opencode plugin

The plugin works with both opencode 1.x and 2.x from one entrypoint (`plugin/index.ts`): opencode 1.x calls its `server()` export and opencode 2.x calls `setup()`. Install its dependencies first:

```bash
cd plugin && npm install
```

opencode 2.x expects a plugin directory under `plugins`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": ["/path/to/keybox-sentinel/plugin"]
}
```

opencode 1.x expects the file under `plugin`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "plugin": ["/path/to/keybox-sentinel/plugin/index.ts"]
}
```

Restart opencode. The plugin exposes `keybox_verify`, `keybox_fetch`, and `keybox_select` tools backed by the scripts.

## Validation semantics

For every keybox and every `<Key>` chain:

1. XML structure and private key present.
2. Private key matches leaf certificate public key.
3. Chain verifies with `openssl verify` to a trusted Google root:
   - Hardware/factory RSA-4096 root (`f92009e853b6b045`). Older re-issues of this root (2016, 2019, 2021) are trusted because they carry the same public key as the current official root.
   - RKP EC P-384 root (`CN=Key Attestation CA1`).
   - The chain's last certificate is trusted only when its public key matches a root published at `/attestation/root`.
   - Software AOSP root is classified and rejected.
4. **Every** certificate serial is absent from Google's CRL (keys treated as decimal and hex).
5. **Every** certificate is within its validity window at current UTC time.

A keybox passes only if all checks pass (`RESULT: OK`, exit 0). The CRL and roots are downloaded live on every run; nothing is cached.

## Sources

Public pools rotate and get revoked constantly. Current source endpoints and quirks (rate limits, captcha, encodings) are in [`sources.json`](sources.json) and [`references/sources.md`](references/sources.md).

## License

MIT — see `LICENSE`.
