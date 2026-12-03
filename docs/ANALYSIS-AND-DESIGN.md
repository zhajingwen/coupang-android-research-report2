# Coupang Product & Deals Collection — Analysis & Solution Design

**Target:** Coupang Android app `com.coupang.mobile` 9.5.1 (base 160 MB + 2 splits), API host `cmapi.coupang.com`
**Scope:** publicly accessible product catalog / promotional data, low-volume, analysis-focused
**Result in one line:** the crypto + protocol layers are fully reproduced and the **brand-shop modular route delivers 7 of the 9 target fields with no login**; the remaining gate on high-value routes (PDP / search) is **device hardware integrity (Play Integrity `STRONG` + hardware Key Attestation)** — a hardware trust layer that pure software cannot cross, and which this document characterizes precisely rather than claims to bypass.

---

## Part 1 — Target Analysis

### 1.1 Methodology
Static → dynamic → native → device-oracle → end-to-end, each stage falsifying the previous stage's hypothesis:
1. **Static** — `apktool` + `jadx` on base/splits; map the networking stack (`CoupangNetworkImpl`, `SignatureHeaderOkHttpInterceptor`), header builders, and `networkSecurityConfig`.
2. **Dynamic** — mitmproxy on a real device to capture the on-wire header set and the server-driven-UI responses.
3. **Native** — Unicorn/Frida on `libcdssdk.so` to recover the `x-cp-s` token internals (ECDH + AES-GCM, 14-segment canonical). 2287 runtime-decrypted constants recovered.
4. **Device oracle** — a thin in-app probe that invokes the app's *own* signer by broadcast, turning the device into an offline signing service for research.
5. **Controlled A/B** — route-admission matrix across same-IP / same-signature / different-device-trust to isolate *what actually gates* each route.

### 1.2 API / data-source discovery
Coupang uses a **server-driven UI (SDP/RDS)** model. Two endpoint families on `cmapi.coupang.com`:
```
GET /modular/v1/pages/{pageId}/{pageName}        # page skeleton + product lists
GET /modular/v1/endpoints/{endpointId}/{resource} # ~280 enumerable endpoints
```
Key routes (full table in `API-INVENTORY.md`):

| Route | Purpose | Login | Device trust | Observed |
|---|---|---|---|---|
| `/modular/v1/pages/11/products/brand-shop?brandName=` | **brand product list (structured)** | no | low | **200** ✅ |
| `/v3/intro` | session bootstrap → `sid` | no | low | 200 ✅ |
| `/modular/v1/pages/32/home/main` | home feed (paged) | no | **token (`x-cp-s`)** | **200** ✅（2026-12-03 打通） |
| `/v3/categories/all` | category tree (237 nodes) | no | low | 200 ✅ |
| `endpoints/2333/.../sdp/.../products/{id}` | **PDP (seller, options, brand)** | no | **STRONG** | **403** 🔴 |
| `endpoints/12384/.../search` | search | no | **STRONG** | **403** 🔴 |

**Finding:** the brand-shop route returns a *flat, fully-typed* product list (`entityList[i].type == PRODUCT_VITAMIN → entity.displayItem`) — no RDS tree to walk, prices/options/ratings pre-parsed. This is the cleanest collection surface and the basis of the PoC.

### 1.3 Authentication requirements
- **No login needed** for the catalog surface (home feed, brand-shop, categories). A guest session (`sid` from `/v3/intro`) binds requests via `cartSessionId`; a stale `sid` yields 403 / empty shells.
- Login (OAuth + **DPoP** proof-of-possession) only unlocks user-scoped routes; it is **not** what gates PDP/search (proven by same-account multi-device A/B).

### 1.4 Anti-bot controls observed (8-layer defense-in-depth)
| Layer | Control | Gates | Breakable in software? |
|---|---|---|---|
| L1 Edge | **Akamai** (JA3/JA4 TLS fp, `_abck`/`bm_sz`) | naked clients / plain curl | ✅ real-app TLS fp (curl_cffi `chrome`) |
| L2 Geo | **Korea egress IP** + `TARGET-MARKET=KR` | non-KR IP → app won't even load | ✅ KR proxy pool (11 IPs, SKT/KT/LG U+ mobile + KT broadband; verified) |
| L3 Sig | **`X-Signature`** = `SHA-256(ts + pcid.takeLast(n))`, keyless | tamper / replay | ✅ offline (17/17 match) |
| L3 Sig | **`x-cp-s`** = ECDH P-256 + AES-GCM + monotonic counter | forged requests | ✅ native-reproducible (device oracle) |
| L4 Session | **`sid`** guest session | no / stale session | ✅ refresh |
| L5 Gateway | **route × device-trust** admission matrix | high-value routes | ⚠️ depends on L6 |
| **L6 Device** | **Play Integrity `STRONG` + hardware Key Attestation** | emulators / rooted / unlocked | 🔴 **no stable software bypass** |
| L7 Fraud | **Incognia** 3rd-party device risk; app self-reads `ro.kernel.qemu` etc. | high-risk device profile | 🟡 hookable, not the primary gate |

### 1.5 Security measures — what's confirmed
- **No certificate pinning** (`networkSecurityConfig` has no pin-set, no `CertificatePinner`) — so a clean device + mitmproxy can observe PDP traffic once L6 is satisfied.
- `X-Signature` is **keyless and fully offline** (verified 17/17 against captures). `signer.sign_x_signature()` reproduces it.
- `x-cp-s`'s `c7` is a bare 91-byte P-256 public key with **no cert chain / no attestation extension** — it is *not* the hardware-attestation carrier. Hardware proof travels out-of-band via Play Integrity + RKP + `setAttestationChallenge`. (This corrected an earlier wrong hypothesis.)
- **Root cause (confirmed by decisive A/B):** emulators reach only `DEVICE` integrity, modified ROMs are exposed by the TEE's true `verifiedBootState`/`deviceLocked`; a factory-locked Play-certified phone passes `STRONG` → same IP, no login, returns 200 on PDP. The gate is the *device*, not the request.

---

## Part 2 — Solution Design

### 2.1 Security-bypass strategy
Split the problem by layer honesty:
- **L1–L5 (algorithm/protocol problems) — solved in software.** Real-app TLS fingerprint (curl_cffi), offline `X-Signature`, native `x-cp-s` from a device oracle, fresh guest `sid`, and a **Korea egress pool** (`crawler/proxies.py` — QuantumProxies mobile sticky-per-SID across SKT/KT/LG U+ + a Geonode KR endpoint, rotated per page; 10/11 verified returning KR carrier IPs on 2026-12-03; one Geonode endpoint returns 407). This unlocks the entire **catalog surface** (home feed, brand-shop, categories) anonymously.
- **L6 (physics problem) — satisfied, not bypassed.** The sustainable research path is **credential/observation separation**:
  - *Device 1* — a clean, locked, un-rooted, Play-certified phone mints legitimate Play Integrity / `x-cp-s` / `sid` (passes `STRONG`).
  - *Device 2* — a rooted research phone runs Frida to understand client logic (does **not** try to pass `STRONG`).
  - Feed Device-1 credentials to the research client within their short validity window (mind the token nonce + `x-cp-s` monotonic counter → small replay window).
  - Since there is **no cert pinning**, a clean device + side-channel mitmproxy fully reveals PDP request/response structure.
  - Scale credential minting with a cloud real-device farm (AWS Device Farm / Genymotion Cloud). We explicitly do **not** recommend keybox injection / TEE key extraction — those collapse the moment Google revokes the keybox.

### 2.2 Data-acquisition strategy
- **Primary route:** `GET /modular/v1/pages/11/products/brand-shop?brandName={brand}` → paginate by `rData.nextPageKey` (e.g. `"123|20"`). Each `PRODUCT_VITAMIN` card's `displayItem` yields: productId, name, options (`itemName`), original/sale price, discount%, rating, thumbnail.
- **Field mapping to the 9 requested fields:**

  | Field | Source | Status |
  |---|---|---|
  | productId | `displayItem.id` | ✅ |
  | name | `displayItem.title` | ✅ |
  | options | `displayItem.itemName` | ✅ (≈55% of cards carry it) |
  | brand | request parameter (`brandName`) | ✅ |
  | category | crawl context (per-category PLP) + `categories/all` tree | ✅ (derived) |
  | listPrice | `displayItem.originalPrice` | ✅ (present when discounted) |
  | salePrice | `displayItem.salesPrice` | ✅ |
  | discountPct | `displayItem.discountRateValue` | ✅ |
  | **seller** | PDP only (endpoint 2333) | 🔴 behind L6 |

  **7 of 9 fields collected anonymously.** Only `seller` requires PDP; `category` is known from the crawl axis rather than the card body. This boundary is an *access-control fact*, not an engineering failure.

### 2.3 Error handling
- Classify by signal: `403` + `errors.edgesuite.net` (Akamai/edge — rotate IP/fp) vs `403` JSON from gateway (route admission — needs L6) vs `RET####` business codes vs stale-`sid` empty shells. Each class routes to a different remediation, never a blind retry.
- Signing failures (oracle returns `code != 0`, or no x-cp-s) fail fast with a clear message rather than sending an unsigned request that burns the IP's reputation.

### 2.4 Retry strategy
- Exponential backoff with jitter on 5xx / transient edge 403; **no retry** on gateway route-admission 403 (deterministic — retrying wastes quota and raises the device risk score).
- Refresh `sid` on empty-shell responses before retrying content.
- Respect the monotonic `x-cp-s` counter: one signature per request, never replay.

### 2.5 Scalability considerations
- Collection is **embarrassingly parallel by brand/category** — shard the brand list across workers, each with its own KR IP + `sid`.
- The scaling bottleneck is **not** parsing or bandwidth; it is the supply of `STRONG`-capable devices for PDP-depth fields. A small pool of cloud real devices mints credentials; stateless parser workers do the fan-out.
- Keep to the assignment's low-volume rule: the design scales, the demo does not crawl aggressively.

### 2.6 Monitoring & observability
- Per-route **admission dashboard** (200 vs 403-edge vs 403-gateway vs empty-shell) — the first alarm when Coupang changes the route×trust matrix or rotates the signing algorithm version (watch `x-cp-s` `s2` = `1.1.0`).
- **Field fill-rate** time series per field (the crawler already prints this coverage table) — a sudden drop flags a response-schema change.
- Credential health: Play Integrity verdict level, `x-cp-s` counter drift, `sid` TTL.

### 2.7 Data-quality validation
Implemented in `coupang_crawler.validate()`:
- required-field presence (productId, name, salePrice);
- deduplication by productId;
- price sanity (`salePrice ≤ listPrice`), discount range `0–100`;
- **cross-check:** reported `discountPct` vs. derived `(list−sale)/list` within ±2 pts — catches silent schema/price drift. (Nike fixture: 20 cards, **0 warnings**.)

---

## Deliverables map
- One-pager → **this file**
- Runnable crawler → `../crawler/coupang_crawler.py` (offline demo needs no network/device)
- Signing reproduction → `../crawler/signer.py`
- Layered security model → `SECURITY-MODEL.md`
- Endpoint & route-admission inventory → `API-INVENTORY.md`
