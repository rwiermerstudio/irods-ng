#!/usr/bin/env python3
"""Summarise a pytest JUnit XML file (Yoda's own API suite) as Markdown."""
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict


def main() -> int:
    root = ET.parse(sys.argv[1]).getroot()
    per = defaultdict(lambda: [0, 0, 0])
    failed = []
    for tc in root.iter("testcase"):
        feat = tc.get("classname", "").split(".")[-1].replace("test_api_", "api_")
        if tc.find("skipped") is not None:
            per[feat][2] += 1
        elif tc.find("failure") is not None or tc.find("error") is not None:
            per[feat][1] += 1
            el = tc.find("failure") if tc.find("failure") is not None else tc.find("error")
            failed.append((feat, tc.get("name"), (el.get("message") or "").splitlines()[0][:200] if el is not None else ""))
        else:
            per[feat][0] += 1
    print("\n# Yoda's own API test suite (yoda-ruleset/tests/features/api)\n")
    print("| Feature | Passed | Failed | Skipped |\n|---|---|---|---|")
    for feat in sorted(per):
        p, f, s = per[feat]
        print(f"| {feat} | {p} | {f} | {s} |")
    tp = sum(v[0] for v in per.values()); tf = sum(v[1] for v in per.values()); ts = sum(v[2] for v in per.values())
    print(f"| **total** | **{tp}** | **{tf}** | **{ts}** |\n")
    if failed:
        print("<details><summary>Failed scenarios</summary>\n")
        for feat, name, msg in failed:
            print(f"- {feat} `{name}`: {msg}")
        print("\n</details>")
    return 0


if __name__ == "__main__":
    sys.exit(main())
