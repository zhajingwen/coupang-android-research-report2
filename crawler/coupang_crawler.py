#!/usr/bin/env python3
"""
Coupang product/deals collector — proof of concept.

Routes implemented (route x device-trust admission matrix: docs/API-INVENTORY.md):

    brand-shop   GET /modular/v1/pages/11/products/brand-shop   [anonymous, 200]
    home feed    GET /modular/v1/pages/32/home/main             [403 w/ X-Signature only; 200 w/ x-cp-s]
    categories   GET /v3/categories/all                         [anonymous, 200]
    reviews      GET /v3/review/bestReview                      [anonymous, 200]
                 GET /v3/review/rating-total-summary            [anonymous, 200]
    session      GET /v3/intro                                  [anonymous, 200]

PDP / search are intentionally NOT implemented: they are gated by Play Integrity
`STRONG` hardware attestation (docs/SECURITY-MODEL.md L6) — an access-control
boundary, not a parsing problem.

Modes
-----
offline (default for brand-shop)  Parse a captured API response from ./fixtures.
                                  Pure stdlib — runs anywhere, no network, no device.

live      Real signed requests through cmapi.py. Needs a Korea egress IP
          (crawler/proxies.txt), curl_cffi, and a signing backend:
            --signer oracle   adb probe app (default)
            --signer frida    in-process Frida RPC (frida_signer/)
            --signer offline  Unicorn enc oracles + issued token (device-free)

dry-run   Print the exact request plan (URL + header set, X-Signature computed)
          without sending anything and without a signing device.

Target schema (題面 9 fields)
    productId · name · options · brand · category · seller · listPrice · salePrice · discountPct

Usage
    python3 coupang_crawler.py                                   # offline brand demo (Nike fixture)
    python3 coupang_crawler.py --src ../fixtures/brandshop_nike_page1.json
    python3 coupang_crawler.py --brand "나이키" --pages 3 --live   # live brand shop
    python3 coupang_crawler.py --sid --live                      # bootstrap a guest sid
    python3 coupang_crawler.py --home 2 --live                   # home feed, 2 pages
    python3 coupang_crawler.py --categories --live               # full category tree
    python3 coupang_crawler.py --reviews --product-id 9724755552 --live
    python3 coupang_crawler.py --home 1 --dry-run                # request plan only
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

HOST = "https://cmapi.coupang.com"
ROUTE_BRAND = "/modular/v1/pages/11/products/brand-shop"
ROUTE_HOME = "/modular/v1/pages/32/home/main"
ROUTE_CATEGORIES = "/v3/categories/all"
ROUTE_REVIEW_BEST = "/v3/review/bestReview"
ROUTE_RATING = "/v3/review/rating-total-summary"

DEFAULT_FIXTURE = os.path.join(HERE, "..", "fixtures", "brandshop_nike_page1.json")
DEFAULT_OUT = os.path.join(HERE, "..", "data", "products.jsonl")
DEFAULT_RAW = os.path.join(HERE, "..", "data", "raw")

# The 9 fields requested by the assignment, in order.
TARGET_FIELDS = [
    "productId", "name", "options", "brand",
    "category", "seller", "listPrice", "salePrice", "discountPct",
]


# --------------------------------------------------------------------------- #
# Parsing / normalization (shared by brand-shop and home feed)
# --------------------------------------------------------------------------- #
def _money(pair: Any) -> Optional[int]:
    """Coupang encodes money as ['44,000', '원'] -> 44000 (int)."""
    if isinstance(pair, list) and pair:
        digits = str(pair[0]).replace(",", "").strip()
        return int(digits) if digits.isdigit() else None
    if isinstance(pair, (int, float)):
        return int(pair)
    return None


def _pct(di: dict) -> Optional[float]:
    """Prefer the numeric field; fall back to parsing '57%'."""
    v = di.get("discountRateValue")
    if isinstance(v, (int, float)):
        return float(v)
    raw = di.get("discountRate")
    if isinstance(raw, str) and raw.strip().rstrip("%").isdigit():
        return float(raw.strip().rstrip("%"))
    return None


def normalize_card(display_item: dict, brand: Optional[str],
                   category: Optional[str]) -> dict:
    """Map one `displayItem` to the assignment's 9-field schema.

    `seller` is PDP-only (endpoint 2333) and left None here — see docs.
    `category` is known from collection context (we crawl per brand/category),
    not from the card body, so it is injected by the caller.
    """
    di = display_item
    return {
        # --- the 9 requested fields ---
        "productId":   di.get("id"),
        "name":        di.get("title"),
        "options":     di.get("itemName"),          # e.g. "화이트, 2개"
        "brand":       brand or di.get("brandName"),
        "category":    category,
        "seller":      None,                         # PDP-only (endpoint 2333)
        "listPrice":   _money(di.get("originalPrice")),
        "salePrice":   _money(di.get("salesPrice")),
        "discountPct": _pct(di),
        # --- useful extras (not required, but freely available) ---
        "itemId":        di.get("itemId"),
        "vendorItemId":  di.get("vendorItemId"),
        "ratingAverage": di.get("ratingAverage"),
        "ratingCount":   di.get("ratingCount"),
        "soldOut":       di.get("soldOut"),
        "thumbnail":     di.get("thumbnailSquare") or di.get("thumbnailPanorama"),
    }


def parse_page(payload: dict, brand: Optional[str], category: Optional[str]) -> tuple[list[dict], Optional[str]]:
    """Extract brand-shop product cards and the next-page key from one response."""
    rdata = payload.get("rData") or {}
    rows: list[dict] = []
    for entity in rdata.get("entityList", []):
        if entity.get("type") == "PRODUCT_VITAMIN":
            di = (entity.get("entity") or {}).get("displayItem")
            if isinstance(di, dict):
                rows.append(normalize_card(di, brand, category))
    return rows, (rdata.get("nextPageKey") or None)


def _walk_display_items(obj: Any, out: list[dict], depth: int = 0) -> None:
    """Collect product-like `displayItem` dicts anywhere in a page payload."""
    if depth > 14:
        return
    if isinstance(obj, dict):
        di = obj.get("displayItem")
        if isinstance(di, dict) and di.get("id") and di.get("title"):
            out.append(di)
        for v in obj.values():
            _walk_display_items(v, out, depth + 1)
    elif isinstance(obj, list):
        for it in obj:
            _walk_display_items(it, out, depth + 1)


def _walk_feed_products(obj: Any, out: list[tuple[dict, str]], section: str = "",
                        depth: int = 0) -> None:
    """Collect home-feed product cards (`variableMap` facades) anywhere in a page.

    The personalized feed of `pages/32/home/main` is server-driven (SDP/RDS): each
    page is a list of entities and the product carousels arrive as `DYNAMIC_TEMPLATE`
    widgets whose items are `variableMap` dictionaries with
    `productId / itemId / vendorItemId / productTitle / mainImage / starRating /
    starRatingCount / discountRate / deliveryBadgeV2 / actionMoveSdpDetail`.

    These cards carry identity + merchandising metadata but **no price** (price is
    rendered by the template / fetched by the PDP), unlike brand-shop `displayItem`
    cards. Both shapes are normalized by `parse_home`.
    """
    if depth > 16:
        return
    if isinstance(obj, dict):
        placement = obj.get("placementName") or obj.get("placementId")
        meta = obj.get("metadata")
        feed_type = meta.get("feedType") if isinstance(meta, dict) else None
        sec = section or feed_type or placement or ""
        vm = obj.get("variableMap")
        if isinstance(vm, dict) and (vm.get("productId") or vm.get("productTitle")):
            out.append((vm, str(sec)))
        # RDS/UWIDGET pages carry products as click-action payloads instead:
        #   widget.event.onClickProductUnit<vid>.action.data.data
        #   {productId, vendorItemId, productName, salePrice:"18,900원", image:{url}, trAid}
        elif isinstance(obj.get("productId"), (str, int)) and (
                obj.get("productName") or obj.get("productTitle")):
            tag = obj.get("trAid") or obj.get("searchId") or sec
            out.append((obj, str(tag)))
        for v in obj.values():
            _walk_feed_products(v, out, sec, depth + 1)
    elif isinstance(obj, list):
        for it in obj:
            _walk_feed_products(it, out, section, depth + 1)


def _pct_str(raw: Any) -> Optional[float]:
    """'24%' -> 24.0 (feed cards carry the percentage as a string)."""
    if isinstance(raw, (int, float)):
        return float(raw)
    if isinstance(raw, str):
        t = raw.strip().rstrip("%")
        if t.replace(".", "", 1).isdigit():
            return float(t)
    return None


def _money_str(raw: Any) -> Optional[int]:
    """'18,900원' / '18,900' / 18900 -> 18900."""
    if isinstance(raw, (int, float)):
        return int(raw)
    if isinstance(raw, str):
        digits = "".join(ch for ch in raw if ch.isdigit())
        if digits:
            return int(digits)
    if isinstance(raw, dict):                      # {"value": 18900, ...}
        for k in ("value", "amount", "price"):
            if k in raw:
                return _money_str(raw[k])
    return None


def normalize_feed_card(vm: dict, brand: Optional[str], category: Optional[str],
                        section: str = "") -> dict:
    """Map one home feed card (variableMap or click-action payload) into the schema."""
    img = vm.get("mainImage") or vm.get("image")
    if isinstance(img, dict):
        img = img.get("url")
    return {
        "productId":   vm.get("productId"),
        "name":        vm.get("productTitle") or vm.get("productName"),
        "options":     None,                       # feed cards carry no option string
        "brand":       brand,
        "category":    category,
        "seller":      None,                        # PDP-only (endpoint 2333)
        "listPrice":   _money(vm.get("originalPrice")) or _money_str(vm.get("originalPrice")),
        "salePrice":   _money(vm.get("salesPrice")) or _money_str(vm.get("salePrice")),
        "discountPct": _pct_str(vm.get("discountRate")),
        # --- extras ---
        "itemId":       vm.get("itemId"),
        "vendorItemId": vm.get("vendorItemId"),
        "ratingAverage": vm.get("starRating"),
        "ratingCount":   vm.get("starRatingCount"),
        "thumbnail":     img,
        "badges": [b for b in (vm.get("deliverySpeedTag"), vm.get("deliveryBadgeV2")) if b],
        "deepLink": vm.get("actionMoveSdpDetail"),
        "section": section or None,
        # `variableMap` carousels vs RDS widget click-payloads (the latter carry a price)
        "source": "home_widget" if vm.get("productName") else "home_feed",
    }


def parse_home(payload: dict, brand: Optional[str], category: Optional[str]) -> tuple[list[dict], Optional[str], dict]:
    """Home feed: product cards (both shapes) + nextPageKey + entity-type census."""
    from cmapi import find_key
    rdata = payload.get("rData") or {}
    items: list[dict] = []
    _walk_display_items(rdata, items)
    feed: list[tuple[dict, str]] = []
    _walk_feed_products(rdata, feed)
    seen, rows = set(), []
    for di in items:
        pid = di.get("id")
        if pid in seen:
            continue
        seen.add(pid)
        rows.append(normalize_card(di, brand, category))
    for vm, sec in feed:
        pid = vm.get("productId")
        if not pid or pid in seen:
            continue
        seen.add(pid)
        rows.append(normalize_feed_card(vm, brand, category, sec))
    census: dict[str, int] = {}
    def count_types(obj: Any, d: int = 0) -> None:
        if d > 14:
            return
        if isinstance(obj, dict):
            t = obj.get("type")
            if isinstance(t, str):
                census[t] = census.get(t, 0) + 1
            for v in obj.values():
                count_types(v, d + 1)
        elif isinstance(obj, list):
            for it in obj:
                count_types(it, d + 1)
    count_types(rdata)
    return rows, find_key(rdata, "nextPageKey"), census


ID_KEYS = ("categoryId", "category_id", "cid", "id")
NAME_KEYS = ("categoryName", "category_name", "name", "displayName", "title")


def extract_categories(payload: Any) -> list[dict]:
    """Heuristic walk of /v3/categories/all -> [{categoryId,name,parentId,depth}].

    The concrete schema has not been captured yet (see docs/API-INVENTORY.md);
    heuristics are deliberately permissive and the raw JSON is always saved.
    """
    out: list[dict] = []
    seen: set = set()

    def walk(node: Any, parent: Any, depth: int) -> None:
        if isinstance(node, dict):
            cid = next((node[k] for k in ID_KEYS
                        if isinstance(node.get(k), (str, int)) and str(node[k]).strip()), None)
            name = next((node[k] for k in NAME_KEYS
                         if isinstance(node.get(k), str) and node[k].strip()), None)
            next_parent = parent
            if cid is not None and name is not None:
                # de-duplicate by categoryId: the same category can appear under
                # several parents in the tree, but the assignment wants a flat
                # list of unique categories (keep the first path we reach it by).
                key = str(cid)
                if key not in seen:
                    seen.add(key)
                    out.append({"categoryId": cid, "name": name,
                                "parentId": parent, "depth": depth})
                next_parent = cid
                depth += 1
            for v in node.values():
                walk(v, next_parent, depth)
        elif isinstance(node, list):
            for it in node:
                walk(it, parent, depth)

    walk(payload, None, 0)
    return out


REVIEW_TEXT_KEYS = ("content", "reviewContent", "text", "body", "comment")
REVIEW_RATING_KEYS = ("rating", "score", "starRating", "ratingValue")


def extract_reviews(payload: Any) -> list[dict]:
    """Heuristic walk of review payloads -> [{rating,text,...}]; raw is saved too."""
    out: list[dict] = []

    def harvest(node: Any) -> None:
        if isinstance(node, dict):
            text = next((node[k] for k in REVIEW_TEXT_KEYS
                         if isinstance(node.get(k), str) and node[k].strip()), None)
            rating = next((node[k] for k in REVIEW_RATING_KEYS
                           if isinstance(node.get(k), (int, float))), None)
            if text and rating is not None:
                out.append({
                    "rating": rating,
                    "text": text,
                    "author": node.get("author") or node.get("memberId"),
                    "date": node.get("createdAt") or node.get("regDate") or node.get("date"),
                    "helpful": node.get("helpfulCount") or node.get("likeCount"),
                })
            for v in node.values():
                harvest(v)
        elif isinstance(node, list):
            for it in node:
                harvest(it)

    harvest(payload)
    return out


# --------------------------------------------------------------------------- #
# Data-quality validation
# --------------------------------------------------------------------------- #
def validate(rows: list[dict]) -> list[str]:
    """Row-level sanity checks. Returns a list of human-readable warnings."""
    warnings: list[str] = []
    seen: set = set()
    for i, r in enumerate(rows):
        if not r.get("productId"):
            warnings.append(f"row {i}: missing productId")
            continue
        if r["productId"] in seen:
            warnings.append(f"row {i}: duplicate productId {r['productId']}")
        seen.add(r["productId"])
        lp, sp = r.get("listPrice"), r.get("salePrice")
        if lp is not None and sp is not None and sp > lp:
            warnings.append(f"row {i} ({r['productId']}): salePrice {sp} > listPrice {lp}")
        dp = r.get("discountPct")
        if dp is not None and not (0 <= dp <= 100):
            warnings.append(f"row {i} ({r['productId']}): discountPct out of range: {dp}")
        # cross-check derived discount vs reported discount (±2pt tolerance)
        if lp and sp and dp is not None and lp > 0:
            derived = round((lp - sp) / lp * 100)
            if abs(derived - dp) > 2:
                warnings.append(
                    f"row {i} ({r['productId']}): discount mismatch reported={dp} derived={derived}")
    return warnings


def coverage_table(rows: list[dict]) -> str:
    lines = ["  field          filled      ", "  " + "-" * 28]
    for f in TARGET_FIELDS:
        c = sum(1 for r in rows if r.get(f) not in (None, "", []))
        mark = "OK " if c == len(rows) else ("-- " if c == 0 else "~~ ")
        lines.append(f"  {f:<13} {c:>3}/{len(rows):<4}  {mark}")
    return "\n".join(lines)


def write_jsonl(rows: list[dict], path: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def print_products_report(rows: list[dict], out_path: str, with_sample: bool = True) -> None:
    print(f"\n=== collected {len(rows)} products -> {os.path.relpath(out_path, HERE)} ===\n")
    if rows:
        print("field coverage (9 target fields):")
        print(coverage_table(rows))
    warnings = validate(rows)
    print(f"\ndata-quality: {len(warnings)} warning(s)")
    for w in warnings[:10]:
        print("  !", w)
    if rows and with_sample:
        print("\nsample record:")
        sample = {k: rows[0].get(k) for k in TARGET_FIELDS}
        print(json.dumps(sample, ensure_ascii=False, indent=2))


# --------------------------------------------------------------------------- #
# Signing client (lazy: offline mode stays stdlib-only)
# --------------------------------------------------------------------------- #
def make_client(args) -> Any:
    from cmapi import CmapClient

    # `--signer frida` without a real CP_APP_HEADER: lift the live device descriptor
    # (FCM token, UUIDs, PCID) off the app instead of asking the user to paste it.
    # The `coupang-app` descriptor (FCM token / UUIDs / PCID) is required by every
    # signed route; placeholders produce structurally valid but rejected requests.
    #   frida   : lift it off the running app (attach) and cache it
    #   offline : use the cache only — a device-free run must not touch adb/frida
    #   dry-run : cache only
    if args.signer in ("frida", "offline"):
        env = os.environ.get("CP_APP_HEADER", "")
        if not env or "<pcid>" in env or "<fcm>" in env:
            try:
                import signer as _signer
                allow = (args.signer == "frida" and not args.dry_run)
                if not _signer.adopt_device_descriptor(allow_device=allow):
                    print("[sign] WARNING: no cached device descriptor. Seed it once with "
                          "`python3 frida_signer/sign_client.py --captured` (or --signer frida), "
                          "or set CP_APP_HEADER.")
            except Exception as e:  # keep going: placeholders still exercise the wiring
                print(f"[sign] WARNING: descriptor auto-adopt failed: {e}")

    pool = None
    if not args.dry_run:
        from proxies import ProxyPool
        pool = ProxyPool()
        if not pool:
            print("[live] WARNING: no crawler/proxies.txt — the L2 Korea geo gate "
                  "will block (see proxies.py).")
        else:
            print(f"[live] Korea egress pool: {len(pool)} proxies")
    return CmapClient(signer=("none" if args.dry_run else args.signer),
                      proxies=pool,
                      retries=args.max_retries, timeout=args.timeout,
                      dry_run=args.dry_run, raw_dir=args.raw_dir)


# --------------------------------------------------------------------------- #
# Collection drivers
# --------------------------------------------------------------------------- #
def collect_brand_offline(src: str, brand: str, category: Optional[str]) -> list[dict]:
    with open(src, encoding="utf-8") as f:
        payload = json.load(f)
    rows, nxt = parse_page(payload, brand, category)
    print(f"[offline] parsed {src}")
    print(f"[offline] rCode={payload.get('rCode')} cards={len(rows)} nextPageKey={nxt!r}")
    return rows


def collect_brand_live(client, brand: str, pages: int, category: Optional[str]) -> list[dict]:
    rows: list[dict] = []
    seen: set = set()
    next_key = ""
    for page in range(1, pages + 1):
        payload = client.brand_shop(brand, next_key=next_key, page=page)
        if payload is None:  # dry-run
            return rows
        page_rows, next_key = parse_page(payload, brand, category)
        # the same product can repeat across pages (ads/sponsored slots) -> dedupe
        fresh = []
        for r in page_rows:
            pid = r.get("productId")
            if pid and pid in seen:
                continue
            if pid:
                seen.add(pid)
            fresh.append(r)
        rows.extend(fresh)
        print(f"[live] brand page {page}: {len(fresh)} cards "
              f"({len(page_rows) - len(fresh)} dup)  nextPageKey={next_key!r}")
        if not next_key:
            break
    return rows


def collect_home_live(client, pages: int, brand: Optional[str],
                      category: Optional[str]) -> list[dict]:
    rows: list[dict] = []
    seen: set = set()
    next_key = ""
    for page in range(1, pages + 1):
        payload = client.home_main(page=page, next_key=next_key)
        if payload is None:  # dry-run
            return rows
        page_rows, next_key, census = parse_home(payload, brand, category)
        # the same product can be shown by several carousels (related_ads,
        # keep_shopping_ads, ...) -> de-duplicate across pages, keep first section
        fresh = []
        for r in page_rows:
            pid = r.get("productId")
            if pid and pid in seen:
                continue
            if pid:
                seen.add(pid)
            fresh.append(r)
        rows.extend(fresh)
        page_rows = fresh
        top = ", ".join(f"{k}:{v}" for k, v in sorted(census.items(), key=lambda kv: -kv[1])[:5])
        print(f"[live] home page {page}: {len(page_rows)} products  "
              f"nextPageKey={next_key!r}  entities[{top}]")
        if not next_key:
            break
    return rows


def collect_categories_live(client) -> list[dict]:
    payload = client.categories_all()
    if payload is None:
        return []
    rows = extract_categories(payload)
    print(f"[live] categories: {len(rows)} nodes extracted (raw JSON saved)")
    return rows


def collect_reviews_live(client, product_id: str, item_id: str,
                         vendor_item_id: str) -> tuple[list[dict], Any]:
    best = client.best_review(product_id, item_id, vendor_item_id)
    summary = client.rating_summary(product_id)
    if best is None:
        return [], None
    reviews = extract_reviews(best)
    print(f"[live] reviews: {len(reviews)} parsed for product {product_id}")
    if summary is not None:
        print(f"[live] rating summary keys: {sorted(summary.keys())[:8]}")
    return reviews, summary


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main() -> int:
    ap = argparse.ArgumentParser(
        description="Coupang catalog collector PoC (brand-shop / home / categories / reviews)")
    ap.add_argument("--src", help="offline: captured API JSON (default: Nike fixture)")
    ap.add_argument("--brand", default=None,
                    help="brand name (brand-shop live/offline labeling)")
    ap.add_argument("--category", default=None, help="category label from crawl context")
    ap.add_argument("--pages", type=int, default=3, help="brand-shop: max pages")
    ap.add_argument("--live", action="store_true", help="real HTTP (KR IP + signing)")
    ap.add_argument("--dry-run", action="store_true",
                    help="print request plan only (no network, no token)")
    # explicit route commands
    ap.add_argument("--sid", action="store_true", help="bootstrap a guest sid via /v3/intro")
    ap.add_argument("--home", type=int, metavar="N", help="crawl N home-feed pages")
    ap.add_argument("--categories", action="store_true", help="fetch /v3/categories/all")
    ap.add_argument("--reviews", action="store_true", help="fetch best reviews + rating summary")
    ap.add_argument("--product-id", default="", help="reviews: product id")
    ap.add_argument("--item-id", default="", help="reviews: item id (optional)")
    ap.add_argument("--vendor-item-id", default="", help="reviews: vendor item id (optional)")
    # infra
    ap.add_argument("--signer", default=os.environ.get("CP_SIGNER", "oracle"),
                    choices=["oracle", "frida", "offline", "none"],
                    help="x-cp-s source backend (default: oracle)")
    ap.add_argument("--max-retries", type=int, default=3)
    ap.add_argument("--timeout", type=float, default=60.0)
    ap.add_argument("--raw-dir", default=DEFAULT_RAW, help="save raw responses here")
    ap.add_argument("--out", default=DEFAULT_OUT)
    args = ap.parse_args()

    client = None
    try:
        if args.sid:
            client = make_client(args)
            if args.dry_run:
                client.intro()          # print the plan only
            else:
                client.bootstrap_sid()
            client.print_stats()
            return 0

        if args.categories:
            client = make_client(args)
            rows = collect_categories_live(client)
            if rows:
                out = os.path.join(os.path.dirname(args.out), "categories.jsonl")
                write_jsonl(rows, out)
                print(f"[out] {len(rows)} category nodes -> {out}")
            client.print_stats()
            return 0

        if args.home:
            client = make_client(args)
            rows = collect_home_live(client, args.home, args.brand, args.category)
            if rows:
                out = args.out if args.out != DEFAULT_OUT else os.path.join(
                    os.path.dirname(args.out), "home_feed.jsonl")
                write_jsonl(rows, out)
                print_products_report(rows, out)
            client.print_stats()
            return 0

        if args.reviews:
            if not args.product_id:
                ap.error("--reviews needs --product-id")
            client = make_client(args)
            reviews, _ = collect_reviews_live(
                client, args.product_id, args.item_id, args.vendor_item_id)
            if reviews:
                out = os.path.join(os.path.dirname(args.out), "reviews.jsonl")
                write_jsonl(reviews, out)
                print(f"[out] {len(reviews)} reviews -> {out}")
            client.print_stats()
            return 0

        # default: brand-shop (offline fixture unless --live/--dry-run)
        if args.live or args.dry_run:
            client = make_client(args)
            brand = args.brand or "나이키"
            rows = collect_brand_live(client, brand, args.pages, args.category)
            if rows:
                write_jsonl(rows, args.out)
                print_products_report(rows, args.out)
            client.print_stats()
            return 0

        src = args.src or DEFAULT_FIXTURE
        brand = args.brand or "나이키"
        rows = collect_brand_offline(src, brand, args.category)
        write_jsonl(rows, args.out)
        print_products_report(rows, args.out, with_sample=False)
        return 0
    except KeyboardInterrupt:
        return 130
    except Exception as e:
        print(f"\n[fatal] {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    finally:
        # always release signing backends (frida/offline attach, adb) even on error
        if client is not None:
            client.close()


if __name__ == "__main__":
    sys.exit(main())
