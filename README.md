# Coupang Offensive Security Take-Home — Product & Deals Collection

Reverse-engineering analysis + a runnable proof-of-concept collector for Coupang's
product/promotion data, built against the Android app `com.coupang.mobile` 9.5.1.

> **Ethics / scope.** Only Coupang's own public catalog surface was analyzed, at low
> volume. No login/account attack, no privilege escalation, no bulk crawling. All
> captured signatures/tokens in the evidence are expired and used only for mechanism
> analysis. The PoC's default mode replays nothing — it parses one captured response.

---

## TL;DR

- **Crypto + protocol layers fully reproduced:** Akamai TLS fingerprint, keyless `X-Signature` (17/17 match, reproduced offline), native `x-cp-s` token, guest session `sid`.
- **7 of 9 target fields collected with no login** via the `brand-shop` modular route.
- **`home/main` is open (2026-12-03), and `x-cp-s` is now minted fully offline:**
  `GET /modular/v1/pages/32/home/main` returns **200 `RET0000`** once the request carries
  **`x-cp-s`**; the token is produced **on the host** (`s1` = pure Python + Unicorn `enc`
  oracle over `libcdssdk.so`, no Frida/device). `s1` is reproduced **device-free
  end-to-end, 16/16** (`SHA256(M)==s1`, `crawler/verify_s1_e2e.py`). The earlier "hard 403"
  was measured with `X-Signature` only. See [`docs/HOME-MAIN.md`](docs/HOME-MAIN.md) and
  [`docs/HOME-MAIN-BREAKTHROUGH.md`](docs/HOME-MAIN-BREAKTHROUGH.md).
- **The remaining wall is hardware, not software:** PDP / search still return **403 `RET9999`** *with* a valid `x-cp-s`, i.e. one admission tier higher (Play Integrity `STRONG` + hardware Key Attestation). Characterized, not bypassed.

---

## Run it (30 seconds, no network, no device)

> **Quick start / 快速上手** → [`docs/QUICKSTART.md`](docs/QUICKSTART.md)（中文：
> 离线 30 秒 → dry-run → 真实联网三步，含命令速查、输出字段、报错处理）。

The default **offline** mode parses a real captured Coupang API response and emits the
assignment's 9-field schema. **Standard library only** — nothing to install.

```bash
cd crawler
python3 coupang_crawler.py --brand "나이키" --category "운동화/의류"
```

Expected output: 20 products, a per-field coverage table (5/9 fully filled, 2 partial:
`options` 11/20, `listPrice` 15/20; `category`/`seller` absent),
data-quality validation (0 warnings on the fixture).
Results are written to `data/products.jsonl`.

Reproduce the signatures offline (zero-dependency), validated against live data:
```bash
python3 crawler/signer.py     # X-Signature: keyless SHA-256, 17/17 match
python3 crawler/xcps.py       # x-cp-s: deterministic fields reproduced vs a live token -> PASS
```
See `docs/SIGNING.md`: X-Signature is 100% pure Python; x-cp-s's deterministic fields
are reproduced & validated in pure Python; and `s1` was **cracked to a keyless 3-stage
SHA-256 cascade** over public request data (`SHA256(canonical[::-1])`,
`SHA256(partial[::-1])`, then `SHA256(serialize(…))`) — verified byte-exact against 14
live signings (`crawler/s1_cascade.py`). The earlier "keystore/ECDH-bound" model was
**disproven by live instrumentation**: s1 has no secret and no device binding.

**`s1` is now reproduced device-free end-to-end** for the `home/main` route (16/16,
`SHA256(M)==s1`): the keyless `enc` transform runs in a **Unicorn emulation of the shipped
`libcdssdk.so`** (no device, no Frida, no network); inputs, seam, assembly and the final
SHA are pure Python. The earlier "reproduction is flaky / ~21% off-by-one-byte" was a
one-line oracle-extraction bug (Unicorn's `UC_HOOK_MEM_WRITE` fires before the store
commits), not missing native state — see [`docs/HOME-MAIN-BREAKTHROUGH.md`](docs/HOME-MAIN-BREAKTHROUGH.md).
Porting the obfuscated tail to pure Python (dropping the `.so`) remains an optional optimization.

```bash
python3 crawler/s1_cascade.py    # s1 = SHA256(serialize(H0,H1)), keyless -> PASS 14/14
python3 crawler/verify_s1_e2e.py # home/main s1 device-free end-to-end -> 16/16 (uses crawler/lib/libcdssdk.so; $CDSSDK_SO to override)
```

### All admitted routes — one command each

Every anonymous route in the admission matrix now has a Python collector (transport in
`crawler/cmapi.py`: signed request, sid bootstrap, 403-species classification, retry
with jitter, empty-shell refresh, per-run stats, raw-response capture):

```bash
cd crawler
python3 coupang_crawler.py --sid --live                          # GET /v3/intro -> guest sid
python3 home_offline.py --verify --pages 10                      # ★ home/main -> 200, pure host-side
python3 coupang_crawler.py --home 10 --live --signer offline     # same via the shared transport
python3 coupang_crawler.py --home 10 --live --signer frida       # same, via the in-app signer
python3 coupang_crawler.py --categories --live                   # GET /v3/categories/all
python3 coupang_crawler.py --reviews --product-id 9724755552 --live  # bestReview + rating summary
python3 coupang_crawler.py --brand "나이키" --pages 3 --live      # brand-shop product list
```

`--dry-run` prints the exact request plan (URL + full signed header set, X-Signature
computed offline) with **no network and no device** — useful to verify wiring:

```bash
python3 coupang_crawler.py --home 1 --dry-run
```

Signing backends (`--signer`, or `CP_SIGNER`):

| backend | x-cp-s source | needs |
|---|---|---|
| `oracle` (default) | adb broadcast + logcat probe app | device/emulator + probe app |
| `frida` | `frida_signer/frida_sign.py` (in-process RPC) | frida-server + the app |
| `offline` | `enc_oracle` Unicorn oracles + issued token, wired through `XcpsBuilder` | `CP_SO_PATH=libcdssdk.so`, `unicorn`, `CP_TOKEN_FILE` — **verified 200 on `home/main` (device-free)** |
| `none` | no token; `--live --signer none` sends unsigned requests (X-Signature only) | nothing |

> **Live verification — two passes, both 2026-12-03:**
> 1. **`X-Signature` only** (`--signer none`, KR mobile egress): `/v3/intro`,
>    `/v3/categories/all`, brand-shop and `rating-total-summary` → **200** (60 Nike products
>    across 3 pages, 241 unique category ids); `home/main` → **403 RET9999**. Evidence:
>    `data/live_2026-12-03/`.
> 2. **`+ x-cp-s`** (app's own token through the attach bridge): `home/main` → **200
>    RET0000**; 10 pages → **92** de-duplicated products (`data/home_feed.jsonl`; 44 with a
>    price), signed entirely host-side by `crawler/home_offline.py`. PDP (2333),
>    `search-home` and `viewer/search` stay **403** with the same token.
> `bestReview` is a *global* review feed (productId not honored; PII-adjacent fields, not
> collected). Admission is therefore **per route × credential tier**, not global.

> Status note: the headline signing docs are from 2026-11-30; `enc_oracle/TAIL-ANALYSIS.md`
> Round 10 (2026-12-03) reports s1 assembled fully offline (38/38 M vectors). The
> `offline` backend exposes that path (enc A/B oracles + `XcpsBuilder(s1_builder=...)`).
> Live requests need a Korea egress IP; `crawler/proxies.txt` is gitignored and not
> shipped. Offline demo, dry-run, and all signature self-tests run with stdlib only.

### Live mode (optional — requires Korea IP + a signing backend)

```bash
pip install -r crawler/requirements.txt            # curl_cffi (L1) [+ frida/unicorn per backend]
python3 crawler/proxies.py --check                  # verify the Korea egress pool (L2)
CP_SERIAL=<device> python3 crawler/coupang_crawler.py --brand "나이키" --pages 3 --live
```

- **L2 is handled**: `crawler/proxies.txt` holds a working KR proxy pool (QuantumProxies
  mobile across SKT/KT/LG U+ + a Geonode KR endpoint); `proxies.py` rotates a sticky IP
  per page. `--check` confirmed 10/11 return Korean carrier IPs (the Geonode endpoint
  currently returns `407 Proxy Authentication Required`; replace or drop it).
- **PDP / search are deliberately absent** — even with a valid `x-cp-s` they return
  403 `RET9999`, i.e. gated by Play Integrity `STRONG` hardware attestation (L6), an
  access-control boundary this project characterizes rather than bypasses.

---

## Layout

```
coupang-research/
├── README.md                     ← you are here
├── docs/
│   ├── ANALYSIS-AND-DESIGN.md    ← ★ the one-pager (target analysis + solution design)
│   ├── QUICKSTART.md             ← ★ 快速启动（中文：30 秒离线 / dry-run / live）
│   ├── API-REFERENCE.md          ← ★ 全接口详解（中文：逐接口参数/响应/准入/CLI）
│   ├── SECURITY-MODEL.md         ← 8-layer defense-in-depth model
│   ├── API-INVENTORY.md          ← endpoints + route-admission matrix
│   └── HOME-MAIN.md              ← ★ pages/32/home/main 打通记录（x-cp-s 是门槛）
├── crawler/
│   ├── coupang_crawler.py        ← ★ runnable PoC (offline default, live optional)
│   ├── cmapi.py                  ← ★ signed transport: all admitted routes, retry, sid, stats
│   ├── signer.py                 ← X-Signature (offline) + pluggable x-cp-s backends
│   ├── proxies.py                ← Korea egress pool loader + rotation (L2)
│   ├── xcps.py                   ← x-cp-s structure + pure-Python builder + live-token validator
│   ├── home_offline.py           ← ★ home/main collector: host-side signing only (no adb/frida)
│   ├── selftest_home.py          ← offline home/main parser test (fixtures, stdlib only)
│   ├── s1_cascade.py             ← s1 = keyless 3-stage SHA-256 cascade (verified 14/14)
│   ├── frida_signer/             ← host-side x-cp-s signer (Frida RPC into the real native signer)
│   │   ├── sign_client.py        ·   ★ attach bridge: sign / captured / in-app fetch (+ auto-reconnect)
│   │   ├── fetch_agent.js(.compiled.js) · the Frida agent behind sign_client.py
│   │   ├── frida_sign.py         ·   legacy spawn-based signer (spawn can time out on a warm emulator)
│   │   ├── capture_dss.js        ·   analysis harness: captures the native signing I/O boundary
│   │   ├── agent.js  agent.compiled.js  (prebuilt w/ frida-java-bridge; no npm needed)
│   ├── proxies.txt               ← KR proxy credentials (gitignored; live-mode only)
│   └── requirements.txt          ← live-mode only
├── fixtures/
│   ├── brandshop_nike_page1.json ← real captured API response (offline input)
│   ├── home_main_skeleton.json   ← real home/main page-1 skeleton (nextPageKey "|S1")
│   ├── home_feed_page2.json      ← real home/main feed page (15 product cards)
│   ├── xcps_live_token.txt       ← real x-cp-s token (deterministic-field validation)
│   └── s1_cascade_vectors.json   ← 14 live (H0,H1,M,s1) vectors (hashes only, no device IDs)
└── data/
    └── products_sample.jsonl     ← example output (20 Nike products)
```

## Deliverables → assignment mapping
| Assignment item | Where |
|---|---|
| Analysis & Solution Design one-pager | `docs/ANALYSIS-AND-DESIGN.md` |
| Signature reverse-engineering (X-Signature + x-cp-s) | `docs/SIGNING.md`, `crawler/xcps.py` |
| Simple crawler script | `crawler/coupang_crawler.py` |
| Anti-bot / security measures | `docs/SECURITY-MODEL.md`, one-pager §1.4–1.5 |
| API / data-source discovery | `docs/API-INVENTORY.md`, `docs/API-REFERENCE.md`, one-pager §1.2 |
| Error / retry / scalability / monitoring / data-quality | one-pager §2.3–2.7 |

## What is and isn't collected
| | Fields | Source |
|---|---|---|
| ✅ anonymous | productId, name, options, brand, category, listPrice, salePrice, discountPct | brand-shop route + crawl context |
| 🔴 gated | seller | PDP (endpoint 2333) — behind Play Integrity `STRONG` |

The missing `seller` is an **access-control boundary** (device integrity), not a parsing
or pipeline failure — the one-pager explains the sustainable way to reach it with
legitimate hardware.
