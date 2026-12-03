# Live fetch log — 2026-12-03 (real requests to cmapi.coupang.com)

Environment: cloud sandbox, Korea mobile egress via `crawler/proxies.txt` (QuantumProxies,
SKT/KT/LG U+), TLS fingerprint `curl_cffi impersonate="chrome"`, app headers
(`coupang-app`, `X-Timestamp`, `X-Signature` computed offline). **No `x-cp-s` token was
sent** (`--signer none`): X-Signature only.

Volume: 4 routes × 1–3 requests, plus one repeated home probe. No login, no PDP, no search,
no review-text harvesting.

## Request log

| # | Endpoint | Requests | HTTP | rCode | Result |
|---|---|---|---|---|---|
| 1 | `GET /v3/intro` | 1 | 200 | RET0000 | guest `sid` issued (40 chars) |
| 2 | `GET /v3/categories/all?cartSessionId=…` | 1 | 200 | RET0000 | 187,795 B; 241 unique category ids (478 heuristic nodes) |
| 3 | `GET /modular/v1/pages/11/products/brand-shop?brandName=나이키&cartSessionId=…&nextPageKey=…` | 3 | 200 | RET0000 | 20 cards/page → 60 unique products; `totalCount` 81,426; next key `122|60` |
| 4 | `GET /modular/v1/pages/32/home/main?apiCall=true&…` | 1 | **403** | RET9999 | gateway admission — signed app stack only |
| 5 | `GET /v3/review/rating-total-summary?productId=9727537520` | 1 | 200 | RET0000 | product-bound aggregate below |
| 6 | `GET /v3/review/bestReview?productId=9727537520&itemId=…` | 1 | 200 | RET0000 | **global best-review feed** (ignores productId; contains displayName/emailToken) → NOT delivered |

## Findings

1. **Signature enforcement is per route, not global.** `/v3/intro`, `/v3/categories/all`,
   brand-shop, and rating-summary return 200 with only `X-Signature` (no `x-cp-s`).
   The app-signed matrix in `docs/API-INVENTORY.md` shows these as 200; this run shows
   they are also reachable by an unsigned client with a KR IP.
   **Follow-up A/B (same day): the server does not enforce `X-Signature` on these routes
   at all.** `/v3/intro` and brand-shop returned `200 RET0000` with a correct signature,
   a garbage 64-hex value, and with the `X-Signature`/`X-Timestamp` headers removed
   entirely. So admission here is L1 (TLS) + L2 (KR IP) only; `X-Signature` is a
   faithfully reproduced *client* algorithm, not a gate on the anonymous routes.
2. **`home/main` stays gated** (403 RET9999) without `x-cp-s` — consistent with the
   "route × device-trust" model; do not retry this 403 (deterministic).
3. **`bestReview` is not product-scoped** as called: its `rData.reviews[]` carries
   different `productId`s (aroma oil, pot, mouse, sofa, …). Treat it as a global feed.
   Because raw records include `displayName` / `emailToken`, no review text is delivered;
   only the product-bound `rating-total-summary` is exported.
4. **PDP/search were not attempted**; `seller` remains behind Play Integrity `STRONG`.

## Data package

| File | Rows | Notes |
|---|---|---|
| `products_nike_60.jsonl` | 60 | 9-field schema; seller=null; category="운동화/의류" (crawl-context label). Unique productIds 60; prices KRW 6,880–138,900; discount 0–74 %; options filled 30/60; `listPrice` 46/60; 0 data-quality warnings |
| `categories_478.jsonl` | 478 | heuristic nodes; 241 unique categoryId (tree aliases/repeats included) |
| `rating_summary_9727537520.json` | — | ratingCount 3,018; average 5.0; score 4.7; 5★ 2,572 / 4★ 243 / 3★ 98 / 2★ 30 / 1★ 75 |

Raw responses are kept locally in `data/raw/` (gitignored) for evidence; they are not part
of any deliverable (review payloads contain PII-adjacent fields).

## Reproduce

```bash
cd crawler
export CP_APP_HEADER="COUPANG|Android|15|9.5.1||<fcm>|<uuid>|Y|MI 8|<pcid>|<cart>|XXHDPI|1|0||wifi|-1|||Asia/Seoul|<pcid>||1080|420|-1|1.0|true"
python3 coupang_crawler.py --categories --live --signer none --max-retries 1
python3 coupang_crawler.py --brand "나이키" --pages 3 --category "운동화/의류" --live --signer none --max-retries 1
python3 coupang_crawler.py --reviews --product-id 9727537520 --live --signer none --max-retries 1
```
