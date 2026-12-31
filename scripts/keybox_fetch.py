#!/usr/bin/env python3
"""Fetch and normalize public Android keybox catalogs, or download one keybox.

Examples:
    python3 keybox_fetch.py --sources evoker,lonix,lengkey --class rkp --limit 20 --out catalog.json
    python3 keybox_fetch.py --download https://evoker.qzz.io/keys/xxxx.xml --dest keybox.xml \
        --expect-sha256 <sha256>

Catalog entries are normalized dicts with:
    source, id, name, url, sha256, expires_at, root_kind, rkp, algorithm,
    status, revoked, valid, downloadable, ...
`valid` is only the source's claim; always run keybox_verify.py before use.
"""
import argparse
import hashlib
import json
import os
import sys
import urllib.request

UA = "Mozilla/5.0 keybox-sentinel"
EVOKER_INDEX = "https://evoker.qzz.io/keys.json"
EVOKER_BASE = "https://evoker.qzz.io/"
LONIX_LATEST = "https://lonixbox.xyz/kb/latest.json"
LONIX_HISTORY = "https://lonixbox.xyz/kb/history.json"
LENGKEY_CATALOG = "https://raw.githubusercontent.com/muchen118/leng-key/main/site/catalog.json"
RAWBIN_CATALOG = "https://rawbin.dpejoh.com/catalog"
SINGLE_SOURCES = {
    "fakhrads": "https://keybox.fakhrads.dev/keybox.xml",
    "yuri": "https://raw.githubusercontent.com/Yurii0307/yurikey/main/key",
    "ddex": "https://raw.githubusercontent.com/dare-devil-ex/keyboxxBot/main/keybox.xml",
}


def http_get(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def http_json(url, timeout=30):
    return json.loads(http_get(url, timeout).decode("utf-8"))


def classify_subject(subject):
    s = subject or ""
    if "f92009e853b6b045" in s:
        return "hardware"
    if "Key Attestation CA1" in s and "PQC" not in s:
        return "rkp"
    if "PQC" in s:
        return "pqc"
    if "Software Attestation Root" in s:
        return "software"
    return "unknown"


def fetch_evoker(timeout):
    data = http_json(EVOKER_INDEX, timeout)
    out = []
    for k in data:
        root = k.get("root") or {}
        kind = root.get("kind") or classify_subject(root.get("subject"))
        alg = k.get("key_format") or k.get("algorithm")
        file_rel = k.get("file") or ""
        out.append({
            "source": "evoker",
            "id": k.get("filename"),
            "name": k.get("filename"),
            "url": (EVOKER_BASE + file_rel) if file_rel else None,
            "sha256": k.get("sha256_xml"),
            "expires_at": k.get("expires_at"),
            "root_kind": kind,
            "rkp": kind == "rkp",
            "algorithm": alg,
            "status": k.get("status"),
            "revoked": bool(k.get("crl_revoked")),
            "crl_reason": k.get("crl_reason"),
            "valid": k.get("status") == "strong" and not k.get("crl_revoked"),
            "downloadable": bool(file_rel),
            "updated_at": k.get("updated_at"),
            "manufacturer": k.get("manufacturer"),
        })
    return out


def fetch_lonix(timeout):
    latest = http_json(LONIX_LATEST, timeout)
    hist = {}
    try:
        h = http_json(LONIX_HISTORY, timeout)
        hist = {i.get("version"): i for i in h.get("items", [])}
    except Exception:
        pass
    item = hist.get(latest.get("version")) or {}
    chain = item.get("chain") or []
    root_subject = chain[-1].get("subject", "") if chain else ""
    kind = classify_subject(root_subject) if root_subject else "unknown"
    return [{
        "source": "lonix",
        "id": latest.get("version"),
        "name": latest.get("version"),
        "url": latest.get("url"),
        "sha256": latest.get("sha256"),
        "expires_at": latest.get("expires"),
        "root_kind": kind,
        "rkp": kind == "rkp",
        "algorithm": "unknown",
        "status": "unknown",
        "revoked": None,
        "valid": True,
        "downloadable": bool(latest.get("url")),
        "updated_at": latest.get("updated"),
    }]


def fetch_lengkey(timeout):
    cat = http_json(LENGKEY_CATALOG, timeout)
    out = []
    for i in cat.get("items", []):
        kind = classify_subject(i.get("root_subject"))
        revoked = i.get("revocation") == "revoked"
        three_green = bool(i.get("three_green"))
        out.append({
            "source": "lengkey",
            "id": i.get("id"),
            "name": i.get("name"),
            "url": i.get("url"),
            "sha256": i.get("sha256"),
            "expires_at": i.get("leaf_not_after"),
            "root_kind": kind,
            "rkp": bool(i.get("rkp")),
            "algorithm": i.get("algorithm"),
            "status": "three_green" if three_green else (i.get("revocation") or "not_green"),
            "revoked": revoked,
            "valid": three_green and not revoked,
            "downloadable": bool(i.get("url")),
            "vendor": i.get("vendor"),
            "serial": i.get("serial"),
        })
    return out


def fetch_rawbin(timeout):
    d = http_json(RAWBIN_CATALOG, timeout)
    out = []
    for x in d.get("entries", []):
        rkp = bool(x.get("rkp"))
        src = x.get("source") or ""
        if src == "AOSP":
            kind = "software"
        elif rkp:
            kind = "rkp"
        else:
            kind = "hardware"
        revoked = bool(x.get("revoked"))
        soft = bool(x.get("softbanned"))
        out.append({
            "source": "rawbin",
            "id": x.get("id"),
            "name": f"{src} {x.get('version')}".strip(),
            "url": None,
            "sha256": None,
            "expires_at": x.get("expires_at"),
            "root_kind": kind,
            "rkp": rkp,
            "algorithm": "unknown",
            "status": "revoked" if revoked else ("softbanned" if soft else "unknown"),
            "revoked": revoked or soft,
            "valid": not revoked and not soft,
            "downloadable": False,
            "serial": x.get("serial"),
            "timestamp": x.get("timestamp"),
        })
    return out


def fetch_single(name, timeout):
    url = SINGLE_SOURCES[name]
    return [{
        "source": name,
        "id": name,
        "name": name,
        "url": url,
        "sha256": None,
        "expires_at": None,
        "root_kind": "unknown",
        "rkp": None,
        "algorithm": "unknown",
        "status": "unknown",
        "revoked": None,
        "valid": True,
        "downloadable": True,
    }]


ADAPTERS = {
    "evoker": fetch_evoker,
    "lonix": fetch_lonix,
    "lengkey": fetch_lengkey,
    "rawbin": fetch_rawbin,
}


def wanted(entry, klass, include_invalid):
    if not include_invalid and entry.get("valid") is False:
        return False
    if klass == "any":
        return True
    kind = entry.get("root_kind")
    if klass == "rkp":
        return entry.get("rkp") is True or kind == "rkp"
    return kind == klass


def do_download(url, dest, expect_sha, timeout):
    data = http_get(url, timeout)
    sha = hashlib.sha256(data).hexdigest()
    if expect_sha and sha.lower() != expect_sha.lower():
        print(f"SHA256 mismatch: got={sha} expected={expect_sha}", file=sys.stderr)
        return 1
    if dest != "-":
        parent = os.path.dirname(os.path.abspath(dest))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(dest, "wb") as f:
            f.write(data)
        print(f"saved={dest} bytes={len(data)} sha256={sha}")
    else:
        sys.stdout.buffer.write(data)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sources", default="evoker,lonix,lengkey",
                    help="comma list: evoker,lonix,lengkey,rawbin,fakhrads,yuri,ddex")
    ap.add_argument("--class", dest="klass", default="any",
                    choices=["any", "rkp", "hardware", "software", "pqc", "unknown"])
    ap.add_argument("--include-invalid", action="store_true", help="keep revoked/expired catalog entries")
    ap.add_argument("--limit", type=int, default=0, help="max entries after filtering (0 = all)")
    ap.add_argument("--out", default="-", help="output JSON path ('-' = stdout)")
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--download", metavar="URL", help="download a single keybox from URL")
    ap.add_argument("--dest", help="destination path for --download")
    ap.add_argument("--expect-sha256", help="expected SHA-256 for --download")
    args = ap.parse_args(argv)

    if args.download:
        if not args.dest:
            ap.error("--download requires --dest")
        return do_download(args.download, args.dest, args.expect_sha256, args.timeout)

    sources = [s.strip() for s in args.sources.split(",") if s.strip()]
    entries = []
    errors = {}
    for name in sources:
        try:
            if name in ADAPTERS:
                entries.extend(ADAPTERS[name](args.timeout))
            elif name in SINGLE_SOURCES:
                entries.extend(fetch_single(name, args.timeout))
            else:
                errors[name] = "unknown source"
        except Exception as e:
            errors[name] = f"{type(e).__name__}: {e}"
        # refresh lonix/history or other calls can be rate-limited; continue on errors

    entries = [e for e in entries if wanted(e, args.klass, args.include_invalid)]

    def sort_key(e):
        # valid/better first, then latest expiry (string ISO-ish), then source/name
        return (0 if e.get("valid") else 1, "" if e.get("valid") else "z",
                tuple(-ord(c) for c in (e.get("expires_at") or "")))

    # Simpler deterministic sort: valid first, expires_at desc, source/name
    entries.sort(key=lambda e: (0 if e.get("valid") else 1,
                                -(int("".join(filter(str.isdigit, (e.get("expires_at") or "")[:10]))) if (e.get("expires_at") or "")[:4].isdigit() else 0),
                                e.get("source") or "", e.get("name") or ""))
    if args.limit and args.limit > 0:
        entries = entries[: args.limit]

    summary = {
        "generated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "sources": sources,
        "class": args.klass,
        "errors": errors,
        "count": len(entries),
        "entries": entries,
    }
    if args.out == "-":
        print(json.dumps(summary, indent=2))
    else:
        with open(args.out, "w") as f:
            json.dump(summary, f, indent=2)
        by_source = {}
        for e in entries:
            by_source[e.get("source")] = by_source.get(e.get("source"), 0) + 1
        print(f"wrote={args.out} count={len(entries)} by_source={by_source} errors={errors}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
