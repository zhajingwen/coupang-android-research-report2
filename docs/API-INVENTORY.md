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
| **200** | RET0000 | GET | `/modular/v1/pages/32/home/main?apiCall=true` (**+`x-cp-s`**) | no | token |
| **403** | RET9999 | GET | `/modular/v1/pages/32/home/main` (no `x-cp-s`) | no | none |
| **403** | RET9999 | GET | `/modular/v1/endpoints/2333/sdp/v2/platform/products/{id}` (**PDP**) | no | **STRONG** |
| **403** | RET9999 | GET | `/modular/v1/pages/47/sdp-atf-ads/{id}/{vi}` | no | **STRONG** |
| **403** | RET9999 | GET | `/modular/v1/pages/43/search-home` | no | **STRONG** |
| 404 | RET0400 | GET | `/v3/products/search` (legacy) | — | — |

**Admission is per-route and layered** (2026-12-03 update):

- `X-Signature` only → `/v3/*`, brand-shop: **200**; `home/main`, PDP, `search-home`: **403**.
- `+ x-cp-s`（app 现签令牌）→ `home/main`: **200**; PDP / `search-home` / `viewer/search`: still **403**.

So `x-cp-s` is the **device-trust admission token** for the modular *page* tier; PDP and
search sit one tier higher. See [`HOME-MAIN.md`](HOME-MAIN.md) for the A/B evidence
(including that a token minted for another path is also accepted — it is a credential,
not a per-request MAC).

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

## Home-feed response shape (`pages/32/home/main`, 200 with `x-cp-s`)
```
rData.entityList[]            # 4–6 entities per page
rData.nextPageKey             # "|S1" first, then protobuf-base64 cursors
rData.requestUris.asyncProductUris   # e.g. .../125728/lapse-promotion-widget-data

entity.type == "DYNAMIC_TEMPLATE" -> entity.template.variableFacade
    .carouselItemVariableFacades[].variableMap = {
        productId, itemId, vendorItemId, productTitle, mainImage,
        starRating, starRatingCount, discountRate: "24%",
        deliveryBadgeV2, deliverySpeedTag, actionMoveSdpDetail: "coupang://product?pId=..."
    }
entity.type == "UWIDGET_ENTITY" -> widget.data.viewPagerItems   (banner carousel)
entity.type == "LINK_GROUP"     -> links[]                      (quick grid 2xN)
entity.type == "DUMMY"          -> asyncUrlKey                  (async widget data)
entity.type == "ON_SCREEN_GHOST_LOG"                            (exposure only, no content)
```
Captured 2026-12-03 (host-side signing, `crawler/home_offline.py`): 10 pages → **92**
de-duplicated products, two card shapes:

* `DYNAMIC_TEMPLATE.variableFacade.carouselItemVariableFacades[].variableMap` — identity +
  title + image + `starRating`/`discountRate` + delivery badges + deep link (37 rows);
* `UWIDGET_ENTITY.widget.event.onClickProductUnit<vid>.action.data.data` —
  `{productId, vendorItemId, productName, salePrice:"18,900원", image:{url}, trAid}` (55 rows).

Aggregate: `salePrice` 44/92, `starRating` 37/92, `discountRate` 24/92, deep link 92/92.
**No price** on home cards (price is template/PDP-side) — unlike brand-shop `displayItem`.
