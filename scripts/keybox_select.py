#!/usr/bin/env python3
"""Verify, filter, dedupe, rank and zip Android keybox.xml files.

For each input file runs keybox_verify.py --json. Keeps only fully valid files,
optionally filters by root class / algorithm presence, dedupes by leaf serial
and SHA-256, ranks by leaf expiry (latest first), and writes a ZIP containing
`keybox-NN-exp-YYYY-MM-DD.xml` files plus `MANIFEST.txt`.

Examples:
    python3 keybox_select.py --out keybox-validos.zip --count 10 --class rkp a.xml b.xml
    python3 keybox_select.py --dir ./candidates --out valid.zip --require-rsa
"""
import argparse
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERIFY = HERE / "keybox_verify.py"


def verify(path):
    p = subprocess.run([sys.executable, str(VERIFY), "--json", str(path)],
                       capture_output=True, text=True)
    try:
        data = json.loads(p.stdout)
        return data["results"][0], p.returncode
    except Exception:
        return None, p.returncode


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*", help="keybox xml files")
    ap.add_argument("--dir", help="directory to scan for *.xml")
    ap.add_argument("--out", required=True, help="output zip path")
    ap.add_argument("--count", type=int, default=10, help="max keyboxes in zip (0 = all)")
    ap.add_argument("--class", dest="klass", default="any",
                    choices=["any", "rkp", "hardware", "software", "pqc", "unknown"])
    ap.add_argument("--require-ecdsa", action="store_true")
    ap.add_argument("--require-rsa", action="store_true")
    args = ap.parse_args(argv)

    files = [Path(f) for f in args.files]
    if args.dir:
        files.extend(sorted(Path(args.dir).glob("*.xml")))
    if not files:
        ap.error("no input files (pass files or --dir)")

    selected = []
    seen_serials = set()
    seen_sha = set()
    rejected = []
    for f in files:
        if not f.is_file():
            rejected.append((str(f), "not a file"))
            continue
        r, rc = verify(f)
        if not r:
            rejected.append((str(f), "verifier output parse failed"))
            continue
        if not r.get("ok"):
            rejected.append((str(f), "verify failed: " + json.dumps(r.get("checks", {}))))
            continue
        if args.klass != "any":
            kinds = r.get("root_kinds") or []
            if args.klass not in kinds:
                rejected.append((str(f), f"class {args.klass} not in {kinds}"))
                continue
        if args.require_ecdsa and not r.get("has_ecdsa"):
            rejected.append((str(f), "no ecdsa key"))
            continue
        if args.require_rsa and not r.get("has_rsa"):
            rejected.append((str(f), "no rsa key"))
            continue
        leaf = r["keys"][0]["certificates"][0]
        serial = leaf["serial_hex"]
        if serial in seen_serials or r["sha256"] in seen_sha:
            rejected.append((str(f), "duplicate leaf serial or sha256"))
            continue
        seen_serials.add(serial)
        seen_sha.add(r["sha256"])
        selected.append({"path": str(f), "report": r, "leaf": leaf})

    selected.sort(key=lambda x: x["leaf"]["not_after"], reverse=True)
    if args.count and args.count > 0:
        selected = selected[: args.count]
    if not selected:
        print("no valid keyboxes selected", file=sys.stderr)
        for f, why in rejected:
            print(f"  reject {f}: {why}", file=sys.stderr)
        return 1

    out = Path(args.out)
    if out.parent and str(out.parent) != "":
        out.parent.mkdir(parents=True, exist_ok=True)
    manifest = ["Android keybox files verified by keybox-sentinel", ""]
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for i, item in enumerate(selected, 1):
            r = item["report"]
            leaf = item["leaf"]
            exp_date = leaf["not_after"][:10]
            name = f"keybox-{i:02d}-exp-{exp_date}.xml"
            z.write(item["path"], arcname=name)
            manifest += [
                name,
                f"  source_file={os.path.basename(item['path'])}",
                f"  sha256={r['sha256']}",
                f"  device_id={r.get('device_id')!r}",
                f"  root_kinds={r.get('root_kinds')} ecdsa={r.get('has_ecdsa')} rsa={r.get('has_rsa')}",
                f"  leaf_serial={leaf['serial_hex']}",
                f"  leaf_valid={leaf['not_before']} -> {leaf['not_after']}",
                f"  checks={json.dumps(r.get('checks'))}",
                f"  result={'OK' if r.get('ok') else 'FAIL'}",
                "",
            ]
        z.writestr("MANIFEST.txt", "\n".join(manifest) + "\n")

    import hashlib
    zip_sha = hashlib.sha256(out.read_bytes()).hexdigest()
    print(f"zip={out} entries={len(selected)}+MANIFEST sha256={zip_sha}")
    for item in selected:
        leaf = item["leaf"]
        print(f"  {os.path.basename(item['path'])} root={item['report'].get('root_kinds')} "
              f"exp={leaf['not_after'][:10]} serial={leaf['serial_hex']}")
    if rejected:
        print(f"rejected={len(rejected)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
