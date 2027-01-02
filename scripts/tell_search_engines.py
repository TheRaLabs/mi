#!/usr/bin/env python3
"""Tell Bing and others that the website's pages changed, through IndexNow (https://www.indexnow.org). No account.

    uv run python scripts/tell_search_engines.py            # every page in the live sitemap
    uv run python scripts/tell_search_engines.py --dry-run

The key isn't a secret: docs/KEY.txt is on the website to show that whoever asks also runs that site. Google doesn't take
part in IndexNow. Run it after a guide is new or changed, once the website has it."""

import json
import re
import sys
import urllib.request
from pathlib import Path

SITE = "https://theralabs.github.io/mi/"


def main() -> int:
    keys = [p.stem for p in (Path(__file__).parent.parent / "docs").glob("*.txt") if re.fullmatch(r"[0-9a-f]{32}", p.stem)]  # fmt: skip
    if len(keys) != 1:
        print(f"docs/ has {len(keys)} files named after a key, not one")
        return 1
    with urllib.request.urlopen(f"{SITE}{keys[0]}.txt", timeout=20) as there:
        if there.read().decode().strip() != keys[0]:
            print("the website doesn't show the key yet")
            return 1
    with urllib.request.urlopen(f"{SITE}sitemap.xml", timeout=20) as sitemap:
        pages = re.findall(r"<loc>([^<]+)</loc>", sitemap.read().decode())
    print("\n".join(pages))
    if "--dry-run" in sys.argv:
        return 0
    asked = {
        "host": "theralabs.github.io",
        "key": keys[0],
        "keyLocation": f"{SITE}{keys[0]}.txt",
        "urlList": pages,
    }
    request = urllib.request.Request("https://api.indexnow.org/indexnow", json.dumps(asked).encode(),
                                     {"Content-Type": "application/json; charset=utf-8"})  # fmt: skip
    with urllib.request.urlopen(request, timeout=30) as answer:
        print(f"{len(pages)} pages: {answer.status}")  # 200 or 202: taken
    return 0


if __name__ == "__main__":
    sys.exit(main())
