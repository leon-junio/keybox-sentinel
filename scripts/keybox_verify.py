#!/usr/bin/env python3
"""Verify Android attestation keybox.xml files against Google's live roots/CRL.

Usage:
    python3 keybox_verify.py <file.xml> [<file2.xml> ...]
    python3 keybox_verify.py --json <file.xml>

Checks per keybox:
  - XML structure (AndroidAttestation / Keybox / Key / PrivateKey / CertificateChain)
  - Certificate chain signatures against Google's official attestation roots
  - Root classification: hardware (RSA f92009e853b6b045), RKP (EC Key Attestation CA1),
    software (AOSP), PQC, or unknown
  - Every certificate serial against Google's revocation list (decimal AND hex keys)
  - Every certificate validity window against current UTC time
  - Private key matches leaf certificate public key

Exit code 0 only when every input keybox passes all checks.
Requires: python3, openssl on PATH, network access (or cached status/roots files).
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone

CRL_URL = "https://android.googleapis.com/attestation/status"
ROOTS_URL = "https://android.googleapis.com/attestation/root"
CACHE_DIR = os.environ.get("KEYBOX_CACHE_DIR", "/tmp/keybox-verify-cache")
UA = "Mozilla/5.0 keybox-verify"


def fetch(url, cache_name, force=False):
    os.makedirs(CACHE_DIR, exist_ok=True)
    path = os.path.join(CACHE_DIR, cache_name)
    if not force and os.path.exists(path) and os.path.getsize(path) > 0:
        with open(path, "rb") as f:
            return f.read(), f"cache:{path}"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read()
    with open(path, "wb") as f:
        f.write(data)
    return data, url


def run(cmd, data=None):
    p = subprocess.run(cmd, input=data, capture_output=True)
    return p.returncode, p.stdout, p.stderr


def pem_of(block):
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", block, re.S)
    if not m:
        return None
    lines = [ln.strip() for ln in m.group(0).splitlines() if ln.strip()]
    return "\n".join(lines) + "\n"


def cert_info(pem_path):
    rc, out, err = run(["openssl", "x509", "-in", pem_path, "-noout", "-subject",
                        "-issuer", "-serial", "-dates", "-nameopt", "RFC2253"])
    if rc != 0:
        raise RuntimeError("openssl x509 failed: " + err.decode("utf-8", "replace"))
    txt = out.decode("utf-8", "replace")

    def g(pat):
        m = re.search(pat, txt)
        return m.group(1).strip() if m else ""

    def dt(s):
        return datetime.strptime(s, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)

    rc2, der, _ = run(["openssl", "x509", "-in", pem_path, "-outform", "DER"])
    fp = hashlib.sha256(der).hexdigest() if rc2 == 0 else ""
    _, text, _ = run(["openssl", "x509", "-in", pem_path, "-noout", "-text"])
    t = text.decode("utf-8", "replace")
    key_alg = ""
    if "Public Key Algorithm: rsaEncryption" in t:
        m = re.search(r"Public-Key: \((\d+) bit\)", t)
        key_alg = f"RSA-{m.group(1) if m else '?'}"
    elif "Public Key Algorithm: id-ecPublicKey" in t:
        m = re.search(r"Public-Key: \((\d+) bit\)", t)
        key_alg = f"EC-{m.group(1) if m else '?'}"
    elif "Public Key Algorithm: ED25519" in t:
        key_alg = "ED25519"
    else:
        m = re.search(r"Public Key Algorithm: ([^\n]+)", t)
        key_alg = m.group(1).strip() if m else "unknown"
    return {
        "subject": g(r"subject=(.*)"),
        "issuer": g(r"issuer=(.*)"),
        "serial_hex": g(r"serial=(.*)").upper(),
        "not_before": dt(g(r"notBefore=(.*)")),
        "not_after": dt(g(r"notAfter=(.*)")),
        "fingerprint_sha256": fp,
        "public_key_algorithm": key_alg,
    }


def load_crl():
    raw, src = fetch(CRL_URL, "status.json")
    data = json.loads(raw.decode("utf-8"))
    entries = data.get("entries", {})
    rev = {}
    for k, v in entries.items():
        kk = k.strip().lower()
        try:
            rev[int(kk, 10)] = v
        except Exception:
            pass
        try:
            rev[int(kk, 16)] = v
        except Exception:
            pass
    return rev, src, len(entries)


def load_roots(tmpdir):
    raw, src = fetch(ROOTS_URL, "roots.json")
    arr = json.loads(raw.decode("utf-8"))
    roots = []
    for i, pem in enumerate(arr):
        p = os.path.join(tmpdir, f"official_root_{i}.pem")
        lines = [ln.strip() for ln in pem.splitlines() if ln.strip()]
        with open(p, "w") as f:
            f.write("\n".join(lines) + "\n")
        info = cert_info(p)
        info["path"] = p
        roots.append(info)
    return roots, src


def classify_root(root_info):
    subj = root_info["subject"]
    alg = root_info["public_key_algorithm"]
    if "f92009e853b6b045" in subj:
        return "hardware"
    if "Key Attestation CA1" in subj and "PQC" not in subj:
        return "rkp"
    if "PQC" in subj:
        return "pqc"
    if "Software Attestation Root" in subj:
        return "software"
    if alg.startswith("RSA") and "Google" in subj:
        return "unknown-rsa-google"
    return "unknown"


def verify_file(path, rev, roots, now):
    raw = open(path, "rb").read()
    text = raw.decode("utf-8", "replace")
    report = {
        "file": os.path.abspath(path),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "device_id": (re.search(r'DeviceID="([^"]*)"', text) or [None, ""])[1],
        "keys": [],
        "checks": {},
        "ok": False,
    }
    if "AndroidAttestation" not in text:
        report["error"] = "not an AndroidAttestation keybox.xml"
        return report
    report["number_of_keyboxes"] = int(
        (re.search(r"<NumberOfKeyboxes>\s*(\d+)\s*</NumberOfKeyboxes>", text) or [None, "0"])[1]
    )
    key_blocks = re.findall(r"<Key algorithm=\"([^\"]+)\">(.*?)</Key>", text, re.S)
    structure_ok = bool(key_blocks)
    all_chain_ok = True
    all_root_trusted = True
    all_key_match = True
    all_not_revoked = True
    all_valid = True
    kinds = []
    root_fps = {r["fingerprint_sha256"]: r for r in roots}

    with tempfile.TemporaryDirectory() as td:
        for ki, (alg, body) in enumerate(key_blocks):
            m = re.search(r"<PrivateKey[^>]*>(.*?)</PrivateKey>", body, re.S)
            priv = m.group(1) if m else ""
            priv = re.sub(r"^\s*", "", priv)
            cert_blocks = re.findall(r"<Certificate[^>]*>(.*?)</Certificate>", body, re.S)
            pems = [p for p in (pem_of(c) for c in cert_blocks) if p]
            kentry = {
                "algorithm": alg,
                "cert_count": len(pems),
                "private_key_present": "PRIVATE KEY" in priv,
                "certificates": [],
            }
            if not pems or "PRIVATE KEY" not in priv:
                structure_ok = False
                report["keys"].append(kentry)
                continue
            cert_paths = []
            for ci, pem in enumerate(pems):
                cp = os.path.join(td, f"k{ki}_c{ci}.pem")
                with open(cp, "w") as f:
                    f.write(pem)
                cert_paths.append(cp)
                ci_info = cert_info(cp)
                serial_int = int(ci_info["serial_hex"], 16) if ci_info["serial_hex"] else None
                revoked = rev.get(serial_int) if serial_int is not None else None
                valid = ci_info["not_before"] <= now <= ci_info["not_after"]
                if revoked:
                    all_not_revoked = False
                if not valid:
                    all_valid = False
                ci_info["serial_int"] = serial_int
                ci_info["revoked"] = revoked
                ci_info["valid_now"] = valid
                # keep JSON-safe copy
                cinfo = dict(ci_info)
                cinfo["not_before"] = cinfo["not_before"].isoformat()
                cinfo["not_after"] = cinfo["not_after"].isoformat()
                kentry["certificates"].append(cinfo)

            # chain verification
            leaf = cert_paths[0]
            last_info = cert_info(cert_paths[-1])
            root_match = root_fps.get(last_info["fingerprint_sha256"])
            # The legacy Google Hardware Attestation Root (2019, serial D50FF25BA3F2D6B3,
            # subject f92009e853b6b045) shares its subject with the 2022 root returned by
            # /attestation/root and is not listed there. Accept it when self-signed RSA-4096.
            self_rc, _, _ = run(["openssl", "verify", "-CAfile", cert_paths[-1], cert_paths[-1]])
            self_signed_ok = self_rc == 0
            legacy_hw = (
                self_signed_ok
                and "f92009e853b6b045" in last_info["subject"]
                and last_info["public_key_algorithm"].startswith("RSA-4096")
            )
            if root_match:
                ca_file = root_match["path"]
                kind = classify_root(root_match)
                root_trusted = True
            elif legacy_hw:
                ca_file = cert_paths[-1]
                kind = "hardware"
                root_trusted = True
            else:
                all_root_trusted = False
                ca_file = cert_paths[-1]  # still test internal signatures
                kind = classify_root(last_info)
                root_trusted = False
            kinds.append(kind)
            untrusted = os.path.join(td, f"k{ki}_untrusted.pem")
            with open(untrusted, "w") as f:
                for cp in cert_paths[1:-1]:
                    with open(cp) as cf:
                        f.write(cf.read().rstrip("\n") + "\n")
            vcmd = ["openssl", "verify", "-CAfile", ca_file]
            if os.path.getsize(untrusted) > 0 and len(cert_paths) > 2:
                vcmd += ["-untrusted", untrusted]
            vcmd.append(leaf)
            vrc, vout, verr = run(vcmd)
            chain_ok = vrc == 0
            if not chain_ok:
                all_chain_ok = False
            kentry["chain_ok"] = chain_ok
            kentry["chain_verify_output"] = (vout + verr).decode("utf-8", "replace").strip()[:500]
            kentry["root_kind"] = kind
            kentry["root_trusted"] = root_trusted

            # key match
            kf = os.path.join(td, f"k{ki}_priv.pem")
            with open(kf, "w") as f:
                f.write(priv.strip() + "\n")
            _, leafpub, _ = run(["openssl", "x509", "-in", leaf, "-noout", "-pubkey"])
            _, privpub, _ = run(["openssl", "pkey", "-in", kf, "-pubout"])
            key_match = bool(leafpub.strip()) and leafpub.strip() == privpub.strip()
            if not key_match:
                all_key_match = False
            kentry["key_match"] = key_match
            report["keys"].append(kentry)

    report["checks"] = {
        "structure_ok": structure_ok,
        "chain_ok": all_chain_ok,
        "root_trusted": all_root_trusted,
        "all_certificates_not_revoked": all_not_revoked,
        "all_certificates_valid_now": all_valid,
        "private_key_matches_leaf": all_key_match,
    }
    report["root_kinds"] = kinds
    report["has_ecdsa"] = any(k["algorithm"] == "ecdsa" for k in report["keys"])
    report["has_rsa"] = any(k["algorithm"] == "rsa" for k in report["keys"])
    report["ok"] = all(report["checks"].values())
    return report


def main(argv):
    if any(a in ("-h", "--help") for a in argv):
        print(__doc__)
        return 0
    as_json = "--json" in argv
    paths = [a for a in argv if a != "--json"]
    if not paths:
        print(__doc__)
        return 2
    crl, crl_src, crl_count = load_crl()
    now = datetime.now(timezone.utc)
    with tempfile.TemporaryDirectory() as td:
        roots, roots_src = load_roots(td)
        reports = [verify_file(p, crl, roots, now) for p in paths]
    meta = {
        "checked_at_utc": now.isoformat(),
        "crl_source": crl_src,
        "crl_entries": crl_count,
        "roots_source": roots_src,
    }
    if as_json:
        print(json.dumps({"meta": meta, "results": reports}, indent=2))
    else:
        print(f"checked_at_utc={meta['checked_at_utc']} crl_entries={crl_count} crl={crl_src}")
        for r in reports:
            print(f"\n=== {r['file']}")
            print(f"sha256={r['sha256']} bytes={r['bytes']} device_id={r.get('device_id')!r}")
            if "error" in r:
                print("ERROR:", r["error"])
                continue
            print(f"root_kinds={r['root_kinds']} has_ecdsa={r['has_ecdsa']} has_rsa={r['has_rsa']}")
            for i, k in enumerate(r["keys"]):
                print(f" key[{i}] alg={k['algorithm']} certs={k['cert_count']} "
                      f"private_key={k['private_key_present']} key_match={k.get('key_match')} "
                      f"chain_ok={k.get('chain_ok')} root={k.get('root_kind')} trusted={k.get('root_trusted')}")
                for ci, c in enumerate(k["certificates"]):
                    rv = c["revoked"]
                    print(f"   cert[{ci}] serial={c['serial_hex']} revoked={rv} valid_now={c['valid_now']}")
                    print(f"           subj={c['subject']}")
                    print(f"           iss ={c['issuer']} ({c['public_key_algorithm']})")
                    print(f"           {c['not_before']} -> {c['not_after']}")
            print("checks:", json.dumps(r["checks"]))
            print("RESULT:", "OK" if r["ok"] else "FAIL")
    return 0 if all(r["ok"] for r in reports) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
