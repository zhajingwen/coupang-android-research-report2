# Coupang API & Route-Admission Inventory

> 每个接口的详细说明（参数、响应字段、实测记录、CLI、坑）见
> [API-REFERENCE.md](API-REFERENCE.md)（中文全接口参考）。
>
> Host: `cmapi.coupang.com` · App: `com.coupang.mobile` 9.5.1
> Model: **server-driven UI (SDP/RDS)** — pages return widget skeletons + product lists; ~280 numbered endpoints enumerable from the APK.

## Endpoint families
```
GET /modular/v1/pages/{pageId}/{pageName}          # page skeleton + product lists
GET /modular/v1/endpoints/{endpointId}/{resource}  # ~280 numbered endpoints
GET /v3/{...}                                       # session, categories, reviews
```

## Notable endpoints (static-confirmed + capture-verified)
| endpointId | Path fragment | Purpose |
|---|---|---|
| 2333 | `sdp/v2/platform/products/{id}` | **PDP** (seller, options, brand) |
| 2356 | `sdp/v2/widget/products/` | component-level product |
| 10086 | `sdp/v1/modules/products/` | module-level product |
| 10102 | `api/v1/home/category` | home category |
| 12383 | `global/categories/home` | global category tree |
| 12384 | `api/v1/viewer/search` | search |
| 598 | `discovery-feed/items` | discovery feed |
| 555 / 10099 | `target-promotion-nudging` | deals / promo nudges |
| 112234 | `variable-templates` | template registry (~3 MB) |

## Route-admission matrix (same device · same IP · same session)
Measured with the app's own OkHttp stack, logcat cleared and polled per request.

| HTTP | rCode | Method | Route | Login | Device trust |
|---|---|---|---|---|---|
| **200** | RET0000 | GET | `/v3/intro` → `sid` | no | low |
| **200** | RET0000 | GET | `/v3/categories/all` (237 nodes) | no | low |
| **200** | RET0000 | GET | `/modular/v1/pages/11/products/brand-shop` | no | low |
| **200** | RET0000 | GET | `/v3/review/bestReview` | no | low |
| **200** | RET0000 | GET | `/v3/review/rating-total-summary` | no | low |
| **403** | RET9999 | GET | `/modular/v1/endpoints/2333/sdp/v2/platform/products/{id}` (**PDP**) | no | **STRONG** |
| **403** | RET9999 | GET | `/modular/v1/pages/47/sdp-atf-ads/{id}/{vi}` | no | **STRONG** |
| **403** | RET9999 | GET | `/modular/v1/pages/43/search-home` | no | **STRONG** |
| 404 | RET0400 | GET | `/v3/products/search` (legacy) | — | — |

**Reading:** `200` and `403` coexist on one IP/session/signature — admission is **per registered route (method + path template) × device trust**, not per-IP and not per-signature. The 403s carry `RET9999 시스템 오류` with an edge-echoed `rand` (IP + timestamp), consistent with a gateway integrity gate rather than a business error.

## Brand-shop response shape (the collection surface)
```
rData.entityList[] :
  type == "BANNER" | "LINK_GROUP" | "PRODUCT_GROUP" | "DUMMY"
  type == "PRODUCT_VITAMIN" -> entity.displayItem {
      id, itemId, vendorItemId,
      title, itemName(=options),
      originalPrice:["44,000","원"], salesPrice:["18,900","원"],
      discountRate:"57%", discountRateValue:57,
      ratingAverage, ratingCount, soldOut, thumbnailSquare
  }
rData.nextPageKey : "123|20"   # pagination cursor
rData.totalCount  : 17711
```
One captured Nike page = 20 `PRODUCT_VITAMIN` cards, `totalCount` 17,711 → ~886 pages available. The PoC collects page 1 from the bundled fixture (offline) and demonstrates the exact parse + 9-field mapping.
