---
name: keybox-sentinel
description: Find, validate, and deliver Android key attestation keybox.xml files for TrickyStore / Play Integrity / TEE-KeyMint on user-owned devices. Use whenever the user asks for a keybox, keybox.xml, AndroidAttestation, a TrickyStore or Play Integrity key, asks whether a keybox is revoked/expired/valid, wants to compare factory vs RKP vs software chains, or needs keybox sources, Google CRL checks, or Google attestation root verification.
---

# Keybox Sentinel

Deliver a keybox.xml only after proving locally that the chain is valid and no certificate is in Google's revocation list. Source metadata goes stale and is wrong often enough that it cannot be trusted on its own.

## Hard rules

- Re-fetch the live CRL and official roots, then verify every file with `scripts/keybox_verify.py`. Never report "valid" from a source's JSON alone.
- Check **every** certificate in **every** `<Key>` chain for revocation and validity, not just the leaf.
- CRL keys may be decimal OR hex serial strings. Normalize both when building the lookup table.
- The private key must match the leaf certificate's public key; the chain must verify to a trusted Google root; an AOSP software chain is not acceptable for Play Integrity.
- Do not dump private keys or full XML into chat. Report paths, hashes, serials, dates, root kind, and pass/fail facts.
- Never commit real keybox files or private keys to this repository. Fetch at runtime; keep outputs in `.gitignore`.
- If the requested class (e.g. factory/non-RKP hardware-RSA root, both ECDSA+RSA keys) is unavailable, state that plainly with counts and evidence. Do not silently substitute another class; deliver the fallback only if the user accepts it.

## What is inside a keybox

```xml
<AndroidAttestation>
  <NumberOfKeyboxes>1</NumberOfKeyboxes>
  <Keybox DeviceID="...">          <!-- DeviceID is cosmetic/arbitrary -->
    <Key algorithm="ecdsa">        <!-- or "rsa"; some keyboxes contain both -->
      <PrivateKey format="pem">...</PrivateKey>
      <CertificateChain>
        <NumberOfCertificates>4</NumberOfCertificates>
        <Certificate format="pem">...</Certificate>  <!-- leaf first -->
        ...
        <Certificate format="pem">...</Certificate>  <!-- root last, usually included -->
      </CertificateChain>
    </Key>
  </Keybox>
</AndroidAttestation>
```

## Root classes

`https://android.googleapis.com/attestation/root` returns a JSON array of PEM roots:

| Root | Identification | Meaning |
|---|---|---|
| Hardware / factory | RSA-4096, subject `serialNumber=f92009e853b6b045` | Factory-provisioned Keymaster/KeyMint keyboxes; leaf chains through `Droid CA2/CA3` or `title=TEE` intermediates. Legacy 2019 root serial `D50FF25BA3F2D6B3` (same subject, not listed in `/attestation/root`); current 2022 root serial `F1C172A699EAF51D`. The verifier accepts the legacy root when self-signed RSA-4096. |
| RKP | EC P-384, `CN=Key Attestation CA1, OU=Android, O=Google LLC, C=US` | Remote Key Provisioned keys; normally ECDSA only, 4-cert chain, leaf lifetime ~2 weeks. |
| Software (AOSP) | `CN=Android Keystore Software Attestation Root` | Software attestation; rejected for strong integrity. |
| PQC | `CN=PQC Key Attestation CA1` | Post-quantum root also published. |

Source quirk: `keybox.kowx712.cc` reports `root_type: "hardware"` even for RKP entries — rely on `is_rkp` and the actual chain root, not that label.

## Workflow

1. **Verify a supplied file**:
   ```bash
   python3 scripts/keybox_verify.py /path/to/keybox.xml
   python3 scripts/keybox_verify.py --json /path/to/keybox.xml
   ```
   Exit 0 means structure, chain, trusted root, key match, validity and CRL all pass. CRL/roots are cached in `/tmp/keybox-verify-cache` (`KEYBOX_CACHE_DIR` overrides); delete cached `status.json`/`roots.json` to force refresh.

2. **Fetch candidate catalog**:
   ```bash
   python3 scripts/keybox_fetch.py --sources evoker,lonix,lengkey --class rkp --limit 20 --out catalog.json
   python3 scripts/keybox_fetch.py --download https://evoker.qzz.io/keys/xxxxxxxx.xml --dest keybox.xml --expect-sha256 <sha>
   ```
   Sources, endpoints, fields and quirks are documented in `sources.json` and `references/sources.md`.

3. **Select, dedupe and package verified files**:
   ```bash
   python3 scripts/keybox_select.py --out keybox-validos.zip --count 10 --class rkp file1.xml file2.xml ...
   ```
   Runs `keybox_verify.py` on each input, keeps only `ok`, filters class/algorithm, dedupes by leaf serial + SHA-256, ranks by leaf expiry, writes `keybox-NN-exp-YYYY-MM-DD.xml` plus `MANIFEST.txt`.

4. **Report**:
   ```bash
   python3 scripts/keybox_report.py report.json   # or pipe --json output
   ```
   Render a markdown table from verifier/selector JSON.

5. **Deliver**:
   - Local path: user preference (default suggestion `/home/noel/keybox/keybox.xml`).
   - Windows path via WSL: `D:\Downloads` → `/mnt/d/Downloads/keybox.xml`.
   - Report: path, `sha256sum`, key algorithms, root kind/trusted, all cert serials + CRL status, validity dates, chain/key-match results, and any unmet requirement (e.g. "RKP, ECDSA only, no RSA chain").
   - Keep rejected/reference files under clearly non-conforming names (e.g. `NAO-CONFORME_...xml`, `REVOGADA_...xml`).

6. **Android upload (optional, integration test)**:
   - Java/JUnit adb test lives in `java/`. See `java/README.md` and `scripts/push_keybox_adb.sh`.
   - The test backs up an existing device keybox, pushes to `/data/local/tmp`, installs to `/data/adb/tricky_store/keybox.xml` via `su -c`, and compares SHA-256.
   - Guarded by `RUN_ADB_UPLOAD_TEST=true` so normal `mvn test` never touches a device.

## Edge cases

- **Expired leaf** fails integrity even if absent from CRL. Check `notBefore <= now < notAfter` for every cert.
- **Revoked intermediate** invalidates the whole chain too; the verifier checks all serials.
- **Factory keyboxes are routinely revoked** (`KEY_COMPROMISE`); dates years in the future do not make them usable.
- **RKP validity is short** (leaf ~2 weeks, `Droid CA3` ~2–3 months).
- **MeowDump archives** (`archive/Megatron`, `Megatron16`, `Megatronus`) are nested-encoded: repeated base64, then hex, then ROT13 on Latin-1 — see `references/sources.md`.
- **Rate limits**: `keybox.kowx712.cc` returns HTTP 429 after bursts (~150 requests); `sort=` and `limit=100` can return HTTP 400. Download there needs Turnstile/reCAPTCHA + Telegram verification.
- `openssl verify` needs concatenated intermediates with trailing newlines; XML indentation inside PEM blocks must be stripped.
- When an input keybox has both `<Key algorithm="ecdsa">` and `<Key algorithm="rsa">`, verify and report both chains separately.

## Files

- `scripts/keybox_verify.py` — validator (chain, roots, CRL, validity, key match; `--json`).
- `scripts/keybox_fetch.py` — source adapters → normalized catalog; download helper.
- `scripts/keybox_select.py` — verify/filter/dedupe/rank/zip.
- `scripts/keybox_report.py` — markdown report from JSON.
- `scripts/push_keybox_adb.sh` — adb push/install/checksum helper.
- `plugin/index.ts` — opencode plugin exposing verify/fetch/select as tools.
- `java/` — JUnit 5 test that uploads a keybox to a connected Android device via adb.
- `sources.json` — declarative endpoints and quirks.
- `references/sources.md` — detailed source notes.
