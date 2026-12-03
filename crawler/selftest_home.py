#!/usr/bin/env python3
"""
Offline self-test for the `pages/32/home/main` parser — stdlib only, no network.

    python3 selftest_home.py

Validates `coupang_crawler.parse_home()` against two **real captured** responses
(`fixtures/home_main_skeleton.json`, `fixtures/home_feed_page2.json`):

  page 1 (skeleton)  -> banner / link-group / dummy entities, `nextPageKey == "|S1"`, 0 products
  page 2 (feed)      -> `DYNAMIC_TEMPLATE` widget whose `variableMap` cards are products

Exit code 0 = PASS.
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from coupang_crawler import parse_home  # noqa: E402

FIXTURES = os.path.join(HERE, "..", "fixtures")
SKELETON = os.path.join(FIXTURES, "home_main_skeleton.json")
FEED = os.path.join(FIXTURES, "home_feed_page2.json")
WIDGET = os.path.join(FIXTURES, "home_widget_page8.json")


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main() -> int:
    fails: list[str] = []

    sk = load(SKELETON)
    rows, nxt, census = parse_home(sk, None, None)
    print(f"skeleton : {len(rows)} products  nextPageKey={nxt!r}")
    print(f"           entities: {', '.join(f'{k}:{v}' for k, v in sorted(census.items(), key=lambda kv: -kv[1])[:6])}")
    if rows:
        fails.append(f"skeleton page should carry no products, got {len(rows)}")
    if nxt != "|S1":
        fails.append(f"skeleton nextPageKey expected '|S1', got {nxt!r}")

    feed = load(FEED)
    rows, nxt, census = parse_home(feed, None, None)
    print(f"feed p2  : {len(rows)} products  nextPageKey={(nxt or '')[:24]}...")
    if len(rows) < 15:
        fails.append(f"feed page should yield >=15 products, got {len(rows)}")

    required = ("productId", "name", "itemId", "vendorItemId", "thumbnail")
    for i, r in enumerate(rows):
        for k in required:
            if not r.get(k):
                fails.append(f"row {i} missing {k}")
                break

    if len({r["productId"] for r in rows}) != len(rows):
        fails.append("duplicate productIds in feed page")

    rated = sum(1 for r in rows if r.get("ratingAverage") is not None)
    discounted = sum(1 for r in rows if r.get("discountPct") is not None)
    badged = sum(1 for r in rows if r.get("badges"))
    linked = sum(1 for r in rows if r.get("deepLink"))
    print(f"           rating {rated}/{len(rows)}  discount {discounted}/{len(rows)}  "
          f"badges {badged}/{len(rows)}  deepLink {linked}/{len(rows)}")
    if not rated:
        fails.append("no card carried starRating")
    if not linked:
        fails.append("no card carried actionMoveSdpDetail deep link")

    # the 9-field schema must be present on every row (None allowed where the feed
    # genuinely has no value, e.g. price/seller)
    schema = ("productId", "name", "options", "brand", "category", "seller",
              "listPrice", "salePrice", "discountPct")
    for r in rows:
        missing = [k for k in schema if k not in r]
        if missing:
            fails.append(f"schema gaps {missing}")
            break

    # RDS widget page: products arrive as click-action payloads and DO carry a price
    wrows, _nxt, _c = parse_home(load(WIDGET), None, None)
    priced = sum(1 for r in wrows if r.get("salePrice"))
    print(f"widget p8: {len(wrows)} products  salePrice {priced}/{len(wrows)}")
    if len(wrows) < 15:
        fails.append(f"widget page should yield >=15 products, got {len(wrows)}")
    if not priced:
        fails.append("widget page products should carry salePrice")

    if rows:
        print("sample   : " + json.dumps(rows[0], ensure_ascii=False)[:220] + " ...")

    if fails:
        print("\nFAIL")
        for f in fails[:10]:
            print("  -", f)
        return 1
    print("\nPASS  (home/main parser: skeleton + feed shapes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
