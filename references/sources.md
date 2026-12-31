# Keybox sources, endpoints and quirks

All facts below were observed on 2026-12-30/31. Sources rotate keys and revoke old ones continuously; always verify live.

## Google verification endpoints

- Revocation list (CRL): `https://android.googleapis.com/attestation/status`
  - JSON: `{"entries": {"<serial>": {"status": "REVOKED", "reason": "KEY_COMPROMISE"}, ...}}`
  - Keys can be decimal strings (`"6681152659205225093"`) or hex strings (`"c35747a084470c3135aeefe2b8d40cd6"`). Build lookups with both `int(k,10)` and `int(k,16)`.
  - ~1827 entries on 2026-12-30.
- Official roots: `https://android.googleapis.com/attestation/root`
  - JSON array of PEM strings. Three roots: hardware RSA-4096 (serial `F1C172A699EAF51D`, subject `serialNumber = f92009e853b6b045`), RKP EC P-384 (`CN = Key Attestation CA1`), PQC (`CN = PQC Key Attestation CA1`).
  - Older re-issues of the hardware root (serials `E8FA196314D2FA18` 2016–2026, `D50FF25BA3F2D6B3` 2019–2034, `C36B7C44B9AE1831` 2021–2036; same subject `f92009e853b6b045`) are not in this list but appear at the end of factory keybox chains. All of them share the public key of the 2022 root (see https://developer.android.com/privacy-and-security/security-key-attestation), so the verifier trusts a chain root by public key, never by subject.

## Source catalog

### evoker.qzz.io (best index)

- Index: `https://evoker.qzz.io/keys.json` — JSON array (309 entries observed).
  - Fields: `sha256_xml`, `file` (e.g. `keys/756e3ab0aec1a2fa.xml`), `filename`, `xml_bytes`, `updated_at`, `serials` (hex strings), `expires_at`, `root` (`kind`: `rkp`|`hardware`, `name`, `subject`, `spki`, `serial`, `included`), `chain_ok`, `key_match`, `manufacturer`, `vbstate`, `green`, `red`, `crl_revoked`, `crl_reason`, `crl_checked_at`, `status` (`strong`|`revoked`|`expired`), `dots`.
  - Direct XML: `https://evoker.qzz.io/<file>` (e.g. `.../keys/756e3ab0aec1a2fa.xml`).
  - On 2026-12-30: 277 RKP, 32 hardware (all `revoked`), 227 strong non-revoked (all RKP, ECDSA, Xiaomi).
  - Select e.g.:
    ```python
    import json, urllib.request
    d = json.load(urllib.request.urlopen("https://evoker.qzz.io/keys.json"))
    ok = [k for k in d if k.get("status") == "strong" and not k.get("crl_revoked")]
    best = max(ok, key=lambda k: k.get("expires_at", ""))
    # download https://evoker.qzz.io/ + best["file"], check sha256_xml
    ```

### keybox.kowx712.cc (TAKR)

- List API: `https://keybox.kowx712.cc/api/keyboxes?page=N` (50/page; total 402 observed; default ordering newest first).
  - Fields: `id`, `status` (`valid`|`revoked`|`suspended`), `root_type` (`hardware` for both factory and RKP), `is_rkp`, `key_format` (`ecdsa` or `ecdsa,rsa`), `nearest_expiry`, `created_at`, `download_count`, `cert_count`, `display`.
  - Detail: `GET /api/keyboxes/{id}`; RKP metadata: `GET /api/keyboxes/{id}/rkp`.
  - Download: `POST /api/keyboxes/{id}/download` with Turnstile/reCAPTCHA token header (`Cf-Turnstile-Token` or `Recaptcha-Token`) and Telegram verification; not scriptable. Listing is open.
  - Rate limit: HTTP 429 after bursts (~150 requests); pace requests. `sort=newest`/`sort=status` returned HTTP 400; `limit=100` returned HTTP 400. Default `?page=N` works. Pages 1–6 (ids ~103–402) were all valid RKP (created 2026-12-30); factory entries are older ids (e.g. id 1 created 2026-06-06, `ecdsa,rsa`, `revoked`).
  - The site `https://keybox.kowx712.cc/` has a reCAPTCHA/Turnstile/Telegram bot gate; raw API list is accessible without auth.

### rawbin.dpejoh.com (TAKR/specter mirror)

- Catalog: `https://rawbin.dpejoh.com/catalog` — JSON `{"entries":[...]}` (236 observed).
  - Fields: `id`, `source` (`@Xiaomi_Lei_Jun`, `TAKR`, `Yuri`, `AOSP`, `mirvora`), `version`, `serial`, `text`, `timestamp`, `last_checked`, `revoked`, `softbanned`, `rkp`, `expires_at`.
  - On 2026-12-30: non-RKP entries were all revoked or one software AOSP `softbanned`; newest non-RKP timestamp 2026-11-10. Clean entries (`rkp=true`, `revoked=false`, `softbanned=false`) were RKP.
  - Related repo: `dpejoh/specter` (`src/features/keybox.sh`); `rawbin.dpejoh.com/key/<source>/<version>` appears in downstream catalogs.

### lonixbox.xyz

- Latest: `https://lonixbox.xyz/kb/latest.json` — fields `version`, `certs`, `expires`, `sha256`, `url`, `updated`.
- History: `https://lonixbox.xyz/kb/history.json` — `items[]` with `version`, `file`, `size`, `added`, `certs`, `chain` (subject/issuer/dates/serial), `sha256`, `expires`.
- Keys at `https://lonixbox.xyz/kb/<file>` (e.g. `keybox-evoker-202612302310-10.xml`). History items are RKP chains ending at `Key Attestation CA1`.

### muchen118/leng-key (pool aggregator)

- `https://raw.githubusercontent.com/muchen118/leng-key/main/site/catalog.json` — `counts`, `generated_at`, `items[]`.
  - Item fields: `source`, `version`, `url`, `sha256`, `algorithm`, `serial`, `cert_count`, `leaf_not_before`, `leaf_not_after`, `root_subject`, `rkp`, `three_green`, `revocation`, `vendor`, `rkp_info`, etc.
- `site/green.jsonl`, `site/status.json`, `site/latest.json`; XMLs at `site/keys/<sha10>.xml`.
- Aggregates lonix, rawbin, kp-keybox, yuri. Builder/verifier: `pool.py`. Observed 2026-12-30: 149 items, 148 RKP, 1 static legacy (revoked), 147 three-green.

### keybox.fakhrads.dev

- `https://keybox.fakhrads.dev/keybox.xml` — single RKP keybox (`DeviceID="ZeroOne"`, 4 certs, ECDSA, chain Droid CA3 → Droid CA2 → Key Attestation CA1).

### MeowDump/Integrity-Box archives

- `https://github.com/MeowDump/Integrity-Box/releases/download/archive/Megatron` (~247 KB)
- `.../archive/Megatron16` (~240 KB)
- `.../archive/Megatronus` (~17 KB)
- Encoding pipeline discovered: base64 (10 layers for the big two), then hex, then XML text which is ROT13-encoded Latin-1 (e.g. `<?kzy ...` → `<?xml ...`); Megatron/Megatron16 decode to RKP keyboxes (4 certs, `Key Attestation CA1`). Decode loop:
  ```python
  import base64, codecs, re, binascii
  b = open(name, "rb").read().strip()
  for _ in range(30):
      s = b.decode("latin1").strip()
      if "AndroidAttestation" in s or "<?xml" in s[:200]:
          break
      if re.fullmatch(r"[A-Za-z0-9+/=\s]+", s) and len(s) > 10:
          b = base64.b64decode(re.sub(r"\s+", "", s)); continue
      if re.fullmatch(r"[0-9a-fA-F\s]+", s) and len(re.sub(r"\s+", "", s)) % 2 == 0:
          b = binascii.unhexlify(re.sub(r"\s+", "", s)); continue
      break
  text = codecs.decode(b.decode("latin1"), "rot_13")
  ```

### Other direct sources

- ddex: `https://raw.githubusercontent.com/dare-devil-ex/keyboxxBot/main/keybox.xml` (XML, DeviceID `t.me/lonemods`, ECDSA only, RKP chain; leaf expired 2026-12-30 in observed copy).
- YuriKey: `https://raw.githubusercontent.com/Yurii0307/yurikey/main/key` (base64 XML; DeviceID says RKP; ECDSA only; leaf expired 2026-12-01 in observed copy).
- RootToolbox / KitsuneBox / keybox-auto modules list the same evoker + kowx sources; sources.conf in `RYM-REQUIEM/Requiem_KeyBox` also points to `MeowDump/Integrity-Box` archives and `rawbin.dpejoh.com/catalog`.
- jhaidh26/keybox-sync `keybox_default_backup.xml` is a full factory keybox (ECDSA+RSA, hardware root, valid until 2029) but both leaves are revoked (`KEY_COMPROMISE`).

## Verification script notes

- `scripts/keybox_verify.py` downloads the CRL and roots live on every run; nothing is cached.
- Checks: XML structure, per-key private key presence/match, chain verification with `openssl verify`, chain root public key equal to an official root public key, every cert serial in CRL (decimal+hex), every cert validity window against UTC now.
- `RESULT: OK` / exit 0 only if all checks pass. `--json` emits a machine-readable report.
- It reports `has_ecdsa`, `has_rsa`, `root_kinds` to compare against the user's requirements.
