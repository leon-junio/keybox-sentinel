#!/usr/bin/env python3
"""Render keybox_verify.py --json output as a compact markdown report.

Usage:
    python3 keybox_report.py report.json
    cat report.json | python3 keybox_report.py
"""
import json
import sys


def render_json(data):
    results = data.get("results") if isinstance(data, dict) and "results" in data else [data]
    meta = data.get("meta", {}) if isinstance(data, dict) else {}
    lines = []
    if meta:
        lines.append(f"_checked_at_utc={meta.get('checked_at_utc')} crl_entries={meta.get('crl_entries')}_")
        lines.append("")
    lines.append("| File | Result | Roots | ECDSA | RSA | Leaf serial | Leaf expires | Failures |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for r in results:
        root_kinds = ",".join(r.get("root_kinds") or [])
        leaf_serial = leaf_exp = "-"
        if r.get("keys") and r["keys"][0].get("certificates"):
            c = r["keys"][0]["certificates"][0]
            leaf_serial = c.get("serial_hex", "-")
            leaf_exp = c.get("not_after", "-")
        fails = [k for k, v in (r.get("checks") or {}).items() if not v]
        lines.append(
            f"| {r.get('file', '?')} | {'OK' if r.get('ok') else 'FAIL'} | {root_kinds or '-'} | "
            f"{r.get('has_ecdsa')} | {r.get('has_rsa')} | {leaf_serial} | {leaf_exp} | "
            f"{', '.join(fails) if fails else '-'} |"
        )
    return "\n".join(lines)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if argv:
        with open(argv[0]) as f:
            data = json.load(f)
    else:
        data = json.load(sys.stdin)
    print(render_json(data))
    return 0


if __name__ == "__main__":
    sys.exit(main())
