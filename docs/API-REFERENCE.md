# Coupang cmapi 全接口参考

> 目标：`com.coupang.mobile` 9.5.1 · Host：`https://cmapi.coupang.com`
> 证据：2026-12-03 真实联网实测（韩国移动出口，仅 `X-Signature`、不带 `x-cp-s`）
> ＋ 2026-11 的 app 内抓包矩阵与 APK 静态分析。
> 第一次运行请看 [QUICKSTART.md](QUICKSTART.md)（30 秒离线 → dry-run → live）。
>
> 图例：
> **200** = 本次真实请求返回 `RET0000`；**受保护** = 返回 `403 RET9999`（路由 × 设备信任准入）；
> **未测** = 仅从 `/v3/intro` 服务发现或 APK 编目，未发起请求；**404** = 路由未注册。

本文档按「先总表、再公共协议、再逐接口、再路由目录」组织。所有响应示例均来自真实抓包，
仅对 sid / token / 用户字段做脱敏。

---

## 0. 接口总表

### 0.1 已实测可通（anon，低设备信任）

| # | 方法与路径 | 用途 | 实测 | x-cp-s | 代码入口 |
|---|---|---|---|---|---|
| 1 | `GET /v3/intro` | 访客会话 sid + 服务发现路由表 | **200 RET0000** | 未带，仍 200 | `CmapClient.intro()` |
| 2 | `GET /v3/categories/all` | 全量类目树 | **200 RET0000** | 未带，仍 200 | `CmapClient.categories_all()` |
| 3 | `GET /modular/v1/pages/11/products/brand-shop` | 品牌馆商品列表（分页） | **200 RET0000** | 未带，仍 200 | `CmapClient.brand_shop()` |
| 4 | `GET /v3/review/rating-total-summary` | 商品评分汇总（按 productId） | **200 RET0000** | 未带，仍 200 | `CmapClient.rating_summary()` |
| 5 | `GET /v3/review/bestReview` | “最佳评价”信息流（返回全局流） | **200 RET0000** | 未带，仍 200 | `CmapClient.best_review()` |

### 0.2 受保护 / 不可用

| # | 方法与路径 | 用途 | 实测/矩阵 | 缺失条件 | 是否实现 |
|---|---|---|---|---|---|
| 6 | `GET /modular/v1/pages/32/home/main` | 首页信息流（服务端驱动 UI） | **403 RET9999** | 设备信任（高于 anon） | 已接线，预期 fail-fast |
| 7 | `GET /modular/v1/endpoints/2333/sdp/v2/platform/products/{productId}` | **PDP**：卖家/选项/品牌 | **403 RET9999** | Play Integrity `STRONG` + 硬件 Key Attestation | 不实现（访问控制边界） |
| 8 | `GET /modular/v1/pages/47/sdp-atf-ads/{productId}/{vendorItemId}` | PDP 首屏广告位 | **403 RET9999** | 同上 | 不实现 |
| 9 | `GET /modular/v1/pages/43/search-home` | 搜索首页 | **403 RET9999** | 同上 | 不实现 |
| 10 | `GET /modular/v1/endpoints/12384/api/v1/viewer/search` | 商品搜索 | **受保护**（同族） | 同上 | 不实现 |
| 11 | `GET /v3/products/search`（旧版） | 旧搜索路由 | **404 RET0400** | 已下线 | 不实现 |

> 关键结论：`200` 与 `403` 在同一 IP / 同一 sid / 同一签名栈下共存，说明准入判定是
> **按注册路由（method + path template）× 设备信任**，而不是按 IP、按会话或全局验签。
> 因此本项目只采集“匿名可达”路由，不尝试突破第 6 项之后的硬件完整性边界。

### 0.3 路由族（全部接口的组织方式）

```
GET /v3/{...}                                       # 会话、类目、评价、商品、促销
GET /modular/v1/pages/{pageId}/{pageName}           # 页面骨架 + 组件 + 商品列表
GET /modular/v1/endpoints/{endpointId}/{resource}   # ~280 个编号端点（组件级数据）
```

- `pages` 与 `endpoints` 都由**服务端注册**：`pageId` / `endpointId` 是数字路由键，
  后半段是资源模板；参数因路由而异（`brandName`、`nextPageKey`、`productId`…）。
- 是否放行由「路由 × 设备信任」决定，和 URL 长得像不像无关。
- `/v3/intro` 会在 `serviceInfo` 中下发一批**路由模板**（见 §5.1），可直接当作
  服务端认可的接口目录；但“下发”不等于“匿名可达”，准入仍需逐条实测。

---

## 1. 公共协议层

### 1.1 传输与请求头

| 项 | 值 |
|---|---|
| Base URL | `https://cmapi.coupang.com` |
| TLS | 必须接近 app 的指纹；PoC 用 `curl_cffi impersonate="chrome"`（Akamai L1） |
| 出口 IP | 必须是韩国移动网络（L2）；非 KR 出口先吃 edge 403 |
| 编码 | 查询串 UTF-8 百分号编码（韩文品牌名正常编码） |

每个请求携带的 app 头（`build_signed_headers()` 生成）：

| Header | 说明 |
|---|---|
| `coupang-app` | `\|` 分隔的多段设备/安装描述（含 pcid、locale、分辨率等） |
| `X-COUPANG-FONT-SCALE` | `1.0` |
| `run-mode` | `production` |
| `X-COUPANG-APP-REQUEST` | `true` |
| `baggage` | `enable-upstream-tti-info=true` |
| `x-cp-app-req-time` | epoch 毫秒 |
| `x-view-name` | 页面视图名（默认 `/home`） |
| `X-COUPANG-TARGET-MARKET` | `KR` |
| `X-COUPANG-APP-NAME` | `coupang` |
| `X-CP-APP-ID` | `com.coupang.mobile` |
| `X-CMG-DCO` | 灰度/实验位（固定样例值） |
| `X-COUPANG-ORIGIN-REGION` | `KR` |
| `X-COUPANG-ACCEPT-LANGUAGE` | `en-US` |
| `X-Timestamp` | epoch 毫秒（与 `x-cp-app-req-time` 同值） |
| `X-Signature` | 见 §1.2，纯离线可算 |
| `User-Agent` | `Dalvik/2.1.0 (Linux; U; Android 15; MI 8 Build/…)` |
| `x-cp-s` | 见 §1.3；匿名可达路由可不带（实测） |

> `coupang-app` 中的 `pcid`（**第 9 段**，第 20 段重复）是安装级设备 ID，也是
> `X-Signature` 的唯一输入。**但实测该签名不被服务端校验**：2026-12-03 对 `/v3/intro`、
> brand-shop 做 A/B —— 正确签名 / 垃圾签名 / 完全不带 `X-Signature` 头均返回
> `200 RET0000`。因此占位符 `pcid` 不影响这些匿名路由；`x-cp-s` 路由仍需真实设备值。
> pcid 可从设备 `SharedPrefs wl_pcid` 读取，或直接设置 `CP_APP_HEADER`。

### 1.2 `X-Signature`（可离线复现）

```
X-Signature = SHA-256( X-Timestamp + pcid.takeLast(lastDigit(pcid)) )
```

- `lastDigit(pcid)`：pcid 末位字符的数值 `n`，取 pcid 末尾 `n` 个字符（0 → 空串）。
- 无密钥、无设备绑定；对 17/17 条真实抓包逐字节一致（此为**客户端复现**）。
- **服务端不强制**：值错误、甚至不带该头，匿名路由仍 `200`（见 §1.1 的 A/B）。客户端
  仍按上式计算，只为匹配 app 真实发送值。
- 代码：`crawler/signer.py:sign_x_signature()`；自测 `python3 crawler/signer.py`。

### 1.3 `x-cp-s`（原生 token，14 段规范化串）

结构为 base64 的 `c1..c9&s1..s6`：

| 字段 | 含义 |
|---|---|
| `c1` | 版本常量 `1` |
| `c2` | 客户端算法版本 `1.0.1` |
| `c3` | epoch 毫秒 |
| `c4` | 服务端下发的 123B 密文 |
| `c5` | 包名 `com.coupang.mobile` |
| `c6` | app 版本 `9.5.1` |
| `c7` | 91B EC P-256 SPKI |
| `c8` | `Long.toString(c3, 32)` |
| `c9` | 单调计数器（每次签名递增，绝不重放） |
| `s1` | 无密钥 3 段 SHA-256 级联，覆盖 14 段规范化串 |
| `s2` | 签名算法版本 `1.1.0` |
| `s3` | `CRC32(path + "?" + query)` |
| `s6` | 65B EC 点 |

`x-cp-s` 的规范化串（`|` 连接，共 14 段，均取请求头/请求行的原值）：

```
method | host | path(+query) | coupang-app | x-coupang-font-scale |
x-coupang-app-request | x-cp-app-req-time | x-coupang-target-market |
x-coupang-app-name | x-cp-app-id | x-cmg-dco | x-coupang-origin-region |
x-coupang-accept-language | authorization
```

匿名请求 `authorization` 为空。**查询串参与签名**，所以 sid 刷新后必须重建 URL 再签
（`cmapi.py` 在重试循环内重建 `url_path`）。s1 已离线复现（Unicorn enc oracle +
`XcpsBuilder(s1_builder=...)`，Round 10 38/38 向量）；细节见 `docs/SIGNING.md`。

四种签名后端（`--signer` / `CP_SIGNER`）：

| 后端 | 来源 | 依赖 |
|---|---|---|
| `oracle`（默认） | adb broadcast + logcat 探针 | 设备 + 探针 app |
| `frida` | 进程内 RPC 调用 app 原生签名器 | frida-server + app |
| `offline` | Unicorn enc oracle + `XcpsBuilder` | `CP_SO_PATH`、`unicorn`、`CP_TOKEN_FILE` |
| `none` | 不发 `x-cp-s`（仅 `X-Signature`） | 无 |

### 1.4 访客会话 `sid`

1. `GET /v3/intro` 返回 `rData.sid`（40 位十六进制）。
2. 其余需要会话的路由把 sid 作为查询参数 `cartSessionId` 带上（`CmapClient` 自动注入）。
3. sid 失效的典型表现：HTTP 200 但 `rData` 为空壳；`cmapi` 会**刷新一次 sid 后重试**，
   且刷新后重建 URL + 重新签名。
4. 这是**匿名访客会话**，不是登录态；全流程无账号、无登录。

### 1.5 响应包络

所有 JSON 响应统一为：

```json
{ "rCode": "RET0000", "rMessage": "Success", "rData": { } }
```

| 字段 | 说明 |
|---|---|
| `rCode` | 业务码；`RET0000` 成功（部分接口 `rMessage` 为韩文 `성공`） |
| `rMessage` | 人类可读信息 |
| `rData` | 业务载荷；不同接口结构见下文章节 |

HTTP 状态与业务码是两层：网关拒绝时是 `403 + rCode RET9999`；旧路由是 `404 + RET0400`。

### 1.6 错误分类与重试策略

| 现象 | 分类（`cmapi.py`） | 动作 |
|---|---|---|
| HTTP 403，body 含 `errors.edgesuite.net` | `EdgeBlocked` | 换 IP / 换 TLS 指纹，指数退避重试 |
| HTTP 403，JSON `rCode RET9999` | `GatewayDenied` | **确定性拒绝，禁止重试** |
| HTTP 429 / 500 / 502 / 503 / 504 | 瞬时错误 | 指数退避 + 抖动，换代理重试 |
| 超时 / 连接错误 / 代理失败 | 传输错误 | 同上 |
| HTTP 200 但 `rData` 空壳（无 entityList/list/items） | 会话过期嫌疑 | 刷新 sid 一次，再重试内容 |
| HTTP 200 但 `rCode != RET0000` | 业务错误 | 直接失败，不重试 |
| HTTP 200 但非 JSON | 协议错误 | 直接失败 |
| HTTP 404 / `RET0400` | 路由未注册 | 直接失败 |

退避参数：`delay = min(30s, 2^attempt × 0.5s) × (0.5 + random())`；默认 `--max-retries 3`。
统计：`ok / retries / empty / edge403 / gateway403 / errors`（`print_stats()`）。

---

## 2. 逐接口详解（已实测）

### 2.1 `GET /v3/intro` — 访客会话 + 服务发现

**用途**：签发匿名 sid；下发首页区块入口（`homeSectionList`）与全量路由模板
（`serviceInfo`）。这是所有匿名采集的起点，也是“接口目录”的权威来源。

**请求**

```http
GET /v3/intro HTTP/1.1
Host: cmapi.coupang.com
```

| 参数 | 必填 | 说明 |
|---|---|---|
| — | — | 本次实测无查询参数；`cmapi` 调用时 `need_sid=False` |

**签名与准入**：只带 `X-Signature`、不带 `x-cp-s`，实测 `200 RET0000`（低设备信任）。
2026-12-03 A/B 进一步证明：**连 `X-Signature`（及 `X-Timestamp`）一起删掉仍 `200
RET0000`** —— 该头不被服务端强制，这条路由的准入只取决于 L1（TLS）+ L2（KR 出口）。

**响应结构**（真实抓包，sid 截断）：

```json
{
  "rCode": "RET0000",
  "rMessage": "Success",
  "rData": {
    "apiVersion": "2.2.1",
    "expiredIntroCacheTimeMS": 2592000000,
    "traceSampling": 0.01,
    "sid": "9c42fa…（40 位十六进制）",
    "themeInfo": { "gnbIconWidth": 0, "gnbIconHeight": 0, "splashImageUrl": "" },
    "homeSectionList": [
      {
        "index": 1, "footerType": "NONE", "headerType": "NONE",
        "requestUri": "/modular/v1/pages/32/home/main",
        "id": "TODAY_RECOMMENDATIONS", "title": "오늘의 추천", "type": "HOME",
        "tracking": { "view": { "code": "/home_today_recommendation" } }
      }
    ],
    "serviceInfo": {
      "mobileWebServer": "https://m.coupang.com",
      "currentDate": "20261203122952",
      "updateFlag": "none",
      "testGroupId": 0,
      "lowCdnUrl": "https://thumbnail.coupangcdn.com/thumbnails/remote/mlow/image/",
      "highCdnUrl": "https://thumbnail.coupangcdn.com/thumbnails/remote/mhigh/image/",
      "panoramaThumbnailWidth": 1080,
      "panoramaThumbnailHeight": 1080,
      "promotionThumbnailWidth": 1080,
      "promotionThumbnailHeight": 1080,
      "webBundleInfo": { "configUrl": "https://front.coupangcdn.com/front-web-csr/…json" },
      "notificationServerInfo": {
        "showPosition": "TOPRIGHTSHOWN",
        "domainUrl": "notification-front-web.coupang.com",
        "landingUrl": "https://notification-front-web.coupang.com/m/index"
      },
      "requestUris": { "…": "见 §5.1，共 26 条" },
      "sellerUris": { "…": "见 §5.2，共 6 条" },
      "reviewUris": { "…": "见 §5.3，共 40 条" },
      "sellerReviewUris": { "…": "见 §5.4，共 5 条" },
      "travelBookingUris": { "…": "见 §5.5，共 3 条" },
      "travelServiceInfo": { "urls": { "…": "见 §5.5" }, "minProductId": 100000000000 }
    },
    "adServiceInfo": {
      "view": { "metrics": {
        "exposureTime": { "min": 1, "max": 1000 },
        "viewTime": { "min": 1, "max": 1000 }
      } }
    }
  }
}
```

**字段说明**

| 字段 | 类型 | 说明 |
|---|---|---|
| `sid` | string(40) | 匿名访客会话，后续以 `cartSessionId` 带上 |
| `apiVersion` | string | 模块化 API 版本（`2.2.1`） |
| `expiredIntroCacheTimeMS` | int | intro 缓存期（约 30 天） |
| `homeSectionList[]` | array | 首页区块入口；`requestUri` 指向 `pages/32/home/main` |
| `serviceInfo.requestUris` | map | 商品/类目/促销/弹窗等 26 条路由模板 |
| `serviceInfo.reviewUris` | map | 评价域 40 条路由（读写均有） |
| `serviceInfo.sellerUris` | map | 卖家/店铺域 6 条路由 |
| `adServiceInfo` | object | 广告曝光/观看时长计量边界（1–1000） |

**错误**：响应中找不到 `sid` → `SessionExpired`（结构变更时；raw 会落盘）；
403 按 §1.6 分类；网络错误退避重试。

**CLI**

```bash
cd crawler
python3 coupang_crawler.py --sid --live          # 打印 sid 前缀 + 保存 raw/intro.json
python3 coupang_crawler.py --sid --dry-run       # 只打印请求计划（不联网、不签发）
```

**注意**：sid 是匿名会话，可过期、可刷新；不要把它当登录凭据。`homeSectionList`
当前只有 1 个区块（`TODAY_RECOMMENDATIONS`），其 `requestUri` 即首页接口。

---

### 2.2 `GET /v3/categories/all` — 全量类目树

**用途**：拉取类目树，用于品类上下文/类目采集与结果标注。响应约 188 KB。

**请求**

```http
GET /v3/categories/all?cartSessionId=<sid> HTTP/1.1
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `cartSessionId` | 是（实测带 sid 成功） | 访客会话；`CmapClient` 自动注入 |

**签名与准入**：`X-Signature` only（无 `x-cp-s`）实测 `200 RET0000`。

**响应结构**：

```json
{
  "rCode": "RET0000", "rMessage": "성공",
  "rData": {
    "categoryList": [
      {
        "type": "…", "id": 34647, "name": "서비스", "styledName": "…",
        "description": "…", "linkCode": "…", "nodeType": "…",
        "resource": "…", "ignoreAtCategoryHome": false,
        "children": [ { "…": "递归同构" } ]
      }
    ]
  }
}
```

**字段说明**（节点）：

| 字段 | 说明 |
|---|---|
| `id` | 类目 ID（根：34647 서비스 / 34793 쇼핑 / 35363 티켓 / 304966 테마관） |
| `name` / `styledName` | 名称 / 展示名 |
| `description` | 描述（可空） |
| `type` / `nodeType` | 节点类型（树节点、筛选节点等） |
| `linkCode` / `resource` | 跳转/资源标识 |
| `ignoreAtCategoryHome` | 是否在类目首页隐藏 |
| `children` | 子节点数组，结构同构 |

**实测统计**：4 个根；启发式遍历 478 个节点，去重后 **241 个唯一 categoryId**
（树里存在别名/重复引用，按 ID 去重后再入库）。部分节点带
`assets / searchOption / section / filterType` 变体字段（防御式解析，raw 全量保存）。

**CLI**

```bash
python3 coupang_crawler.py --categories --live
# -> data/categories.jsonl: {categoryId,name,parentId,depth}
```

**注意**：`depth` 是遍历深度，不是官方层级；父子关系以遍历时的 `parentId` 为准。
`raw/categories.json` 保存完整响应，可自行做精确树重建。

---

### 2.3 `GET /modular/v1/pages/11/products/brand-shop` — 品牌馆商品列表

**用途**：按品牌名分页拉取商品卡（本项目的主力采集面：配合 `--brand` / `--category`
采集上下文，可填满 9 字段中的 8 个；API 本身直接提供 6 个）。

**请求**

```http
GET /modular/v1/pages/11/products/brand-shop
    ?brandName=%EB%82%98%EC%9D%B4%ED%82%A4
    &cartSessionId=<sid>
    &nextPageKey=122%7C20 HTTP/1.1
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `brandName` | 是 | 品牌名（URL 编码，如 `나이키`） |
| `cartSessionId` | 是 | 访客会话（自动注入） |
| `nextPageKey` | 否 | 翻页游标；首页不传，后续原样回传 |

**签名与准入**：`X-Signature` only 实测 `200 RET0000`；官方 app 签名栈同样 200。
这是“匿名可达 + 低设备信任”的主力接口。

**响应结构**（`rData` 共 14 个顶层键）：

```json
{
  "rCode": "RET0000", "rMessage": "Success",
  "rData": {
    "entityList": [
      {
        "type": "PRODUCT_VITAMIN",
        "displayItem": {
          "id": 9727537520,
          "itemId": 29109695532,
          "vendorItemId": 93923247698,
          "title": "나이키 에브리데이 쿠션 …",
          "itemName": "화이트, 2세트",
          "originalPrice": ["44,000", "원"],
          "salesPrice": ["16,300", "원"],
          "lowestPrice": ["16,300", "원"],
          "discountRate": "62%",
          "discountRateValue": 62,
          "salesPricePrefix": null,
          "ratingAverage": 5.0,
          "ratingCount": "(3,018)",
          "soldOut": false,
          "adultProduct": false,
          "subscribable": false,
          "badges": ["…"],
          "thumbnailSquare": "https://thumbnail.coupangcdn.com/…/292x292q65ex/…jpg"
        }
      },
      { "type": "BANNER", "…": "非商品卡" },
      { "type": "LINK_GROUP", "…": "非商品卡" },
      { "type": "PRODUCT_GROUP", "…": "商品组" },
      { "type": "DUMMY", "…": "占位" }
    ],
    "brandShopTypes": ["…"],
    "totalCount": 81426,
    "expiresAt": "…",
    "revision": "…",
    "pageUUID": "…",
    "nextPageKey": "122|20",
    "layoutList": [ { "type": "PANORAMA", "…": "…" } ],
    "viewToggle": "…",
    "titleBar": { "…": "…" },
    "searchId": "…",
    "navigators": [ "…" ],
    "requestUris": { "…": "…" },
    "listViewType": "…"
  }
}
```

**商品卡字段字典**（`displayItem`，真实观察 26+ 字段）：

| 字段 | 类型 | 采集用法 |
|---|---|---|
| `id` | int | → `productId` |
| `itemId` / `vendorItemId` | int | 选项级标识，原样保留 |
| `itemProductId` | int | 商品组内 ID |
| `title` | string | → `name` |
| `itemName` | string | → `options`（如 “화이트, 2세트”） |
| `originalPrice` | `["44,000","원"]` | → `listPrice`（去逗号转 int） |
| `salesPrice` | `["16,300","원"]` | → `salePrice` |
| `lowestPrice` | 同上 | 最低价（有则保留） |
| `discountRate` | `"62%"` | → `discountPct`（去 `%`） |
| `discountRateValue` | int | 折扣数值（可直接用） |
| `ratingAverage` | float | 评分均值（商品卡口径） |
| `ratingCount` | `"(3,018)"` | 评价数，**带括号/逗号的字符串**，需清洗 |
| `soldOut` | bool | 售罄标记 |
| `adultProduct` / `subscribable` | bool | 成人/订阅标记 |
| `badges` | array | 角标（火箭配送等） |
| `salesCountText` | string | 销量文案（可空） |
| `promiseDeliveryDate` | string | 承诺到货日 |
| `unitPrice` | object | 单价（如每 100g） |
| `thumbnailSquare` / `thumbnailPanorama` | string | 方图/全景图 URL |
| `displayAttribute` | object | 展示属性（配送/标签） |
| `searchId` | string | 搜索/推荐上下文 ID |
| `salesPricePrefix` | string | 价格前缀（如 “최대” 等） |
| `snsDiscountRate` / `wowOnlyInstantDiscountRate` | number | 会员/即时折扣 |
| `farfetch` | bool | 平台标记 |

**`entityList` 类型**：`PRODUCT_VITAMIN`（商品卡，20 条/页）、`BANNER`、`LINK_GROUP`、
`PRODUCT_GROUP`、`DUMMY`（后四类必须过滤）。`layoutList` 静态登记了 32 种组件布局
（`PANORAMA`、`DOUBLE_GRID_DEFAULT`、`TOP_PRODUCT_GRID`、`BRAND_SHOP_NEW_PRODUCT`…），
用于渲染，不是数据。

**分页**

- 页大小固定 20 个商品卡。
- `nextPageKey` 是不透明游标；实测序列 `122|20` → `122|40` → `122|60`（每页 +20）。
- 终止条件：`nextPageKey` 缺失/为空，或达到自设页数上限。
- `totalCount` 是总量：本次 Nike 实测 **81,426**（旧 fixture 快照为 17,711，说明该值随
  时间/品牌馆变化，**不要硬编码**）。按 20/页理论上限约 4,071 页。

**实测统计（2026-12-03，3 页）**：60 个唯一 productId；价格 6,880–138,900 KRW；
折扣 0–74%；`itemName` 有值 30/60；`originalPrice` 有值 46/60；0 条数据质量告警。

**错误/坑**

- 重复商品：跨页可能重复，入库前按 `productId` 去重。
- `seller` 字段不在此接口内（PDP 才有，见 §3.1）。
- 金额是「格式化字符串 + 货币」二元数组，币种 `원`（KRW）。
- 品牌匹配由服务端做；`brandName` 不是精确 ID，结果可能包含该品牌馆的全部商品。

**CLI**

```bash
python3 coupang_crawler.py --brand "나이키" --pages 3 --live
python3 coupang_crawler.py --brand "나이키" --category "운동화/의류"   # 离线 fixture 演示
```

---

### 2.4 `GET /modular/v1/pages/32/home/main` — 首页信息流（受保护）

**用途**：首页 server-driven UI 信息流，`pageId=32` 由 `/v3/intro` 的
`homeSectionList[0].requestUri` 下发。

**请求**

```http
GET /modular/v1/pages/32/home/main?apiCall=true&cartSessionId=<sid> HTTP/1.1
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `apiCall` | 是（实测） | `true` |
| `cartSessionId` | 是 | 访客会话 |
| `nextPageKey` | 否 | 翻页游标（`cmapi.home_main()` 支持） |

**请求头（关键）**

```http
x-cp-s: <base64 准入令牌>        ← 这条路由的准入关键
X-Timestamp: <ms>
X-Signature: SHA256(X-Timestamp + PCID 末 N 位)    # N = PCID 末位数字
x-view-name: /home
coupang-app: COUPANG|Android|14|9.5.1||…
```

**准入**（2026-12-03 实测，同设备 / 同出口 IP / 同头集）：

| 变体 | 结果 |
|---|---|
| 只发 `X-Signature`（旧 `--signer none`） | **403 `RET9999`**（确定性，`cmapi` fail-fast） |
| 追加 app 现签的 `x-cp-s` | **200 `RET0000`**，`rData.entityList` |
| `x-cp-s` 为另一条 path 签出 | **200 `RET0000`** —— 令牌是设备信任凭证，不做逐字节 path 比对 |

所以 `home/main` 的旧结论（"设备完整性门槛"）**已修正**：门槛是 `x-cp-s`，
带上即通；PDP（2333）/ `search-home` 带同一令牌仍 403，那两档才是更高准入。
完整记录见 [`HOME-MAIN.md`](HOME-MAIN.md)。

**响应结构**（真实 200 样本）

```
rData.entityList[]   # 4~6 个实体/页
rData.nextPageKey    # 首页游标 "|S1"，之后是 protobuf base64 长串
rData.pageUUID / requestPosition / nextUrl / requestUris / expiresAt
```

| entity.type | 内容 |
|---|---|
| `UWIDGET_ENTITY` | banner 轮播（`widget.data.viewPagerItems`） |
| `LINK_GROUP` | 快捷宫格 |
| `BANNER` | 单图 banner |
| `DUMMY` | 占位（`asyncUrlKey`） |
| `DYNAMIC_TEMPLATE` | **商品轮播**：`template.variableFacade.carouselItemVariableFacades[].variableMap` |
| `ON_SCREEN_GHOST_LOG` | 曝光日志（无内容） |
| `LINK` | 后续请求地址（如 `/modular/v1/endpoints/1/recommendation/feeds`） |

商品卡字段（`variableMap`）：`productId / itemId / vendorItemId / productTitle /
mainImage / starRating / starRatingCount / discountRate("24%") /
deliveryBadgeV2 / deliverySpeedTag / actionMoveSdpDetail(coupang://product?…)`。
**首页卡不含价格**（价格在模板渲染 / PDP）；`parse_home()` 对 `listPrice/salePrice`
留 `null`，并用 `source="home_feed"` 与目录卡区分。

**CLI**

```bash
python3 coupang_crawler.py --home 10 --live --signer frida   # 10 页 -> data/home_feed.jsonl
python3 coupang_crawler.py --home 1 --dry-run                # 只打印计划
python3 -I selftest_home.py                                  # 离线解析自测（fixtures）
```

`--signer frida` 走 attach 版设备桥（`frida_signer/sign_client.py`）：启动/复用 app、
调用其原生 `SignatureGeneratorImpl.signData` 取 `x-cp-s`，脚本被销毁会自动重连。

---

### 2.5 `GET /v3/review/bestReview` — “最佳评价”信息流

**用途**：服务端“最佳评价”流。**实测确认它不是按商品过滤的**：传入
`productId=9727537520` 后，返回的 10 条评价却来自精油、锅、鼠标、沙发等不同商品。
应把它当**全局评价流**，而不是商品评价列表。

**请求**

```http
GET /v3/review/bestReview?productId=9727537520&cartSessionId=<sid> HTTP/1.1
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `productId` | 实测传入 | 但服务端**未按它过滤**（本次观察） |
| `itemId` / `vendorItemId` | 否 | `cmapi.best_review()` 支持 |
| `cartSessionId` | 是 | 访客会话 |

**签名与准入**：`X-Signature` only 实测 `200 RET0000`。

**响应结构**：

```json
{
  "rCode": "RET0000", "rMessage": "Success",
  "rData": {
    "reviews": {
      "content": [ { "reviewId": "…", "productId": "…", "rating": 5, "content": "…", "…": "…" } ],
      "metadata": {
        "size": 10, "totalElements": 100, "totalPages": 10,
        "currentPage": 0, "filterDuplicates": false
      }
    },
    "accessPasses": ["<JWT>"]
  }
}
```

**评价记录字段**（观察到 41 个键，以下为与采集相关的）：

| 字段 | 说明 |
|---|---|
| `reviewId` | 评价 ID |
| `productId` / `itemId` / `vendorItemId` | 所属商品/选项 |
| `orderId` | 订单标识（敏感） |
| `rating` | 星级（1–5） |
| `content` | 评价正文 |
| `member` / `displayWriter` / `displayName` | 作者标识/昵称（PII 邻近） |
| `realNameGranted` | 实名标记（PII） |
| `accessPasses` | 访问凭证 JWT（**不得外传**） |

**隐私边界**：原始响应含 `displayName`、`emailToken`、`member`、`accessPasses` JWT。
本项目**不交付评价正文与作者字段**，仅保存到本地 `data/raw/`（gitignored）用于结构
分析。分页元数据 `totalElements=100` 在当前流上是上限，不是商品评价总量。

**CLI**

```bash
python3 coupang_crawler.py --reviews --product-id 9727537520 --live
# -> 本地 reviews.jsonl（{rating,text,author,date,helpful}），不要分发
```

---

### 2.6 `GET /v3/review/rating-total-summary` — 商品评分汇总

**用途**：按 `productId` 返回聚合评分与 5→1 星分布。是**真正的商品绑定**数据
（与 bestReview 的全局流相反）。

**请求**

```http
GET /v3/review/rating-total-summary?productId=9727537520&cartSessionId=<sid> HTTP/1.1
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `productId` | 是 | 商品 ID（实测单独传即可） |
| `cartSessionId` | 是 | 访客会话 |

**签名与准入**：`X-Signature` only 实测 `200 RET0000`。

**响应结构**（真实值）：

```json
{
  "rCode": "RET0000", "rMessage": "Success",
  "rData": {
    "ratingCount": 3018,
    "ratingAverage": 5.0,
    "ratingScore": "4.7",
    "ratingSummaries": [
      { "id": 438005278, "productId": 9727537520,
        "rating": 5, "count": 2572, "percentage": 86 },
      { "rating": 4, "count": 243, "percentage": 8 },
      { "rating": 3, "count": 98,  "percentage": 3 },
      { "rating": 2, "count": 30,  "percentage": 1 },
      { "rating": 1, "count": 75,  "percentage": 2 }
    ]
  }
}
```

**字段说明**

| 字段 | 说明 |
|---|---|
| `ratingCount` | 评价总数（3018 = 2572+243+98+30+75） |
| `ratingAverage` | 算术均值（展示口径，5.0） |
| `ratingScore` | 加权/业务评分（字符串，`4.7`）——与 `ratingAverage` **不是同一个指标** |
| `ratingSummaries[]` | 各星级 `{rating, count, percentage}`；`percentage` 为整数百分比 |
| `id` | 汇总记录 ID（非商品 ID） |

**CLI**：与 bestReview 同一条命令，rating raw 落盘为 `data/raw/rating_<productId>.json`；
本次策展产物 `data/live_2026-12-03/rating_summary_9727537520.json`。

---

## 3. 受保护接口（PDP / 搜索 / 广告）

以下路由来自 APK 静态编目与 app 内抓包矩阵（同一设备/同一 IP/同一会话，用 app 自身
OkHttp 栈发起）。它们统一返回 **403 `RET9999`**，属于 Play Integrity `STRONG` +
硬件 Key Attestation 的访问控制边界，本项目只做表征，不做绕过。

### 3.1 `GET /modular/v1/endpoints/2333/sdp/v2/platform/products/{productId}` — PDP

| 项 | 内容 |
|---|---|
| 用途 | 商品详情（卖家、选项、品牌、详情模块）；`seller` 字段的唯一来源 |
| 路径模板 | `/modular/v1/endpoints/2333/sdp/v2/platform/products/{productId}` |
| 实测 | 403 `RET9999`（app 签名栈） |
| 缺失条件 | Play Integrity `STRONG` + 硬件 Key Attestation（L6） |
| 代码 | 不实现；`coupang_crawler.py` 输出 `seller: null` 并标注原因 |

> 另有一条 `serviceInfo.requestUris.productDetailContents = /v3/deal/content/{productId}`
> 指向 PDP 内容域，未实测；预计同属高设备信任。

### 3.2 `GET /modular/v1/pages/47/sdp-atf-ads/{productId}/{vendorItemId}` — PDP 首屏广告

| 项 | 内容 |
|---|---|
| 用途 | PDP above-the-fold 广告位 |
| 实测 | 403 `RET9999` |
| 缺失条件 | 同 PDP（`STRONG`） |
| 代码 | 不实现 |

### 3.3 `GET /modular/v1/pages/43/search-home` — 搜索首页

| 项 | 内容 |
|---|---|
| 用途 | 搜索首页骨架/推荐 |
| 实测 | 403 `RET9999` |
| 缺失条件 | `STRONG` |
| 代码 | 不实现 |

### 3.4 `GET /modular/v1/endpoints/12384/api/v1/viewer/search` — 商品搜索

| 项 | 内容 |
|---|---|
| 用途 | 关键词商品搜索 |
| 实测 | 受保护（同族 403） |
| 缺失条件 | `STRONG` |
| 参数 | 未验证（按命名应为 keyword/分页类参数）；**不要猜测调用** |
| 代码 | 不实现 |

### 3.5 `GET /v3/products/search`（旧版）— 已下线

| 项 | 内容 |
|---|---|
| 用途 | 旧搜索路由 |
| 实测 | 404 `RET0400` |
| 代码 | 不实现；旧文档中出现的该路由已不可用 |

---

## 4. APK 静态端点编目（编号端点）

`/modular/v1/endpoints/{endpointId}/{resource}` 在 APK 中可枚举出约 **280 个**编号
端点；以下为与本项目目标相关的已编目项。除 2333/12384 外，其余**未逐个发起请求**
（低流量原则），状态为“未测”。

| endpointId | 资源模板 | 用途 | 状态 |
|---|---|---|---|
| **2333** | `sdp/v2/platform/products/{id}` | PDP（卖家/选项/品牌） | 403 `STRONG` |
| **2356** | `sdp/v2/widget/products/` | 组件级商品数据 | 未测 |
| **10086** | `sdp/v1/modules/products/` | 模块级商品数据 | 未测 |
| **10102** | `api/v1/home/category` | 首页类目 | 未测 |
| **12383** | `global/categories/home` | 全局类目树 | 未测 |
| **12384** | `api/v1/viewer/search` | 商品搜索 | 受保护 |
| **598** | `discovery-feed/items` | 发现流 | 未测 |
| **555 / 10099** | `target-promotion-nudging` | 定向促销/优惠提示 | 未测 |
| **112234** | `variable-templates` | 模板注册表（约 3 MB） | 未测 |

补充（来自 `/v3/intro` 下发的编号端点）：`10057` 首评提示、`12432` 通知弹窗、
`13017` 新版通知弹窗、`605` 订阅弹窗、`604` 安装后推送弹窗、`5553` 底部消息盒、
`10062` 购物车提示、`11041` 首页 lite 配置、`11053` 类目页元数据、`600` 卖家合集类目、
`12888` 批量条件评价商品、`34` 旅行网关布局。均已列入 §5 路由目录。

> 枚举方法：从 APK 字符串中提取 `endpointId + 资源模板`，拼成
> `/modular/v1/endpoints/{id}/{resource}`，再逐条**低频率**验证准入。由于每条都是
> 独立注册路由，不能从已通路由推断其他端点可通。

---

## 5. `/v3/intro` 下发的路由目录（全量）

以下路径均原样取自真实 `/v3/intro` 响应（`serviceInfo`）。用途按命名与上下文推断，
方法未逐个确认（多为 GET；`save/delete/upload` 类大概率为 POST）。**未测**表示本次
未发起请求，准入未知；不要因为出现在目录里就认为匿名可调。

### 5.1 `serviceInfo.requestUris`（26 条）

| 名称 | 路径模板 | 用途（推断） |
|---|---|---|
| `productDetailContents` | `/v3/deal/content/{productId}` | 商品详情正文（PDP） |
| `bestCategories` | `/v3/modular/home/preference-categories?preference={preference}` | 首页偏好类目 |
| `categoryTypePromotion` | `/v3/promotions/{categoryType}` | 类目型促销 |
| `targetPromotionNudging` | `/modular/v1/endpoints/555/target-promotion-nudging?displayedNudges={displayedNudges}` | 定向促销提示 |
| `firstReviewNudging` | `/modular/v1/endpoints/10057/first-review-nudging` | 首评提示 |
| `noticePopup` | `/modular/v1/endpoints/12432/notice-popup` | 通知弹窗 |
| `sectionInfo` | `/v3/sections` | 首页板块信息 |
| `promotionProductList` | `/modular/v1/pages/20/products/promotions/{promotionId}` | 促销商品列表 |
| `brandShop` | `/modular/v1/pages/11/products/brand-shop?brandName={brandName}` | 品牌馆商品列表（已实现） |
| `redirectKeyword` | `/v3/redirectKeyword/scheme?type={type}&keyword={keyword}` | 关键词跳转 scheme |
| `optInConsent` | `/v3/events/types/consent` | 订阅/同意事件 |
| `options` | `/v3/products/{productId}/options` | 商品选项 |
| `categoryList` | `/modular/v1/endpoints/11053/category-page-meta/{idType}/{id}?depth={childrenDepth}` | 类目页元数据 |
| `brandWish` | `/v3/endpoint/brand-wish/{action}` | 品牌收藏 |
| `brandShopSubCategory` | `/modular/v1/pages/12/products/brand-shop/components/{componentId}?brandName={brandName}` | 品牌馆子类目组件 |
| `optInPopupNudging` | `/modular/v1/endpoints/605/opt-in-popup-nudging` | 订阅弹窗提示 |
| `pushOptInNudging` | `/modular/v1/endpoints/604/app-installed-popup-nudging` | 安装后推送订阅弹窗 |
| `messageBoxNudgingUrl` | `/modular/v1/endpoints/5553/bottom/message-box-nudging` | 底部消息盒提示 |
| `brandShopSearchBox` | `/modular/v1/pages/11/products/brand-shop?brandName={brandName}&keyword={keyword}` | 品牌馆内搜索 |
| `travelCalendarOffdays` | `/v3/travel/offdays` | 旅行日历休假日 |
| `homeRelatedProduct` | `/v3/products/types/ASYNC?contentTypes=HOME_RELATED_PRODUCT:{productId}&cartSessionId={cartSessionId}` | 首页相关商品（异步） |
| `brandShopCollection` | `/modular/v1/pages/7/products/brand-shop/collection?codeId={codeId}&type={type}&sortType={sortType}&preview={preview}&componentId={componentId}` | 品牌馆合集 |
| `noticePopup-new` | `/modular/v1/endpoints/13017/notice-popup-v2` | 新版通知弹窗 |
| `categoriesHome` | `/v3/categories/home` | 类目首页（对应端点 10102） |
| `refreshCutOffInfo` | `/modular/v1/endpoints/10062/cart/tooltipInfo` | 购物车截止提示 |
| `mainLiteConfig` | `/modular/v1/endpoints/11041/main-lite-config` | 首页 lite 配置 |

### 5.2 `serviceInfo.sellerUris`（6 条）

| 名称 | 路径模板 | 用途（推断） |
|---|---|---|
| `sellerCollectionDetail` | `/modular/v1/pages/10/seller/collection/detail` | 卖家合集详情 |
| `storeSearch` | `/modular/v1/pages/2/seller/store/webView?webViewType=SEARCH` | 店铺内搜索 |
| `sellerCollectionCategories` | `/modular/v1/endpoints/600/seller/collection/categories?componentId={componentId}` | 卖家合集类目 |
| `sellerCollectionSearchList` | `/modular/v1/pages/29/seller/collection/search?pageType=COLLECTION_SEARCH_RESULT` | 卖家合集搜索结果 |
| `storeMain` | `/modular/v1/pages/2/seller/store/webView?webViewType=HOME` | 店铺主页 |
| `storeSubCategory` | `/modular/v1/pages/2/seller/store/webView?webViewType=CATEGORY&componentId={componentId}` | 店铺子类目 |

### 5.3 `serviceInfo.reviewUris`（40 条）

| 名称 | 路径模板 | 用途（推断） |
|---|---|---|
| `commentList` | `/v3/review/comment/list` | 评价评论列表 |
| `dislike` | `/v3/review/dislike` | 评价点踩 |
| `save` | `/v3/review/save` | 保存评价 |
| `delete` | `/v3/review/delete` | 删除评价 |
| `demandReviewProducts` | `/v3/reviewer/demandReviewProducts` | 待评价商品 |
| `reviewerPdpLink` | `/v3/reviewer/pdpLink` | 评价者 PDP 链接 |
| `reviewerProfileAndReviews` | `/v3/reviewer-search/profile-with-reviews` | 评价者资料 + 评价 |
| `writableInfo` | `/v3/review/writable-info` | 可写评价信息 |
| `productIdInfo` | `/v3/review/category` | 评价类目信息 |
| `writeTemplate` | `/v3/review/write-template` | 写评价模板 |
| **`bestReview`** | `/v3/review/bestReview` | 最佳评价流（**已实测**） |
| `attachedImageList` | `/v3/review/attachment/images` | 评价附图列表 |
| `find` | `/v3/review` | 评价详情 |
| `adventurerProductList` | `/v3/reviewer/adventurer/product/list` | 评价冒险家商品 |
| `commentDelete` | `/v3/review/comment/delete` | 删除评论 |
| `commentSave` | `/v3/review/comment/save` | 保存评论 |
| `reviewSearch` | `/v3/review-search` | 评价搜索 |
| `reviewHome` | `/v3/review/home` | 评价首页 |
| `interactionHistoryCheck` | `/v3/review/interactionHistory/check` | 互动历史检查 |
| `reviewerDisplayImageUpload` | `/v3/reviewer/display-image` | 评价者头像上传 |
| `surveyTotalSummary` | `/v3/review/survey-total-summary` | 问卷汇总 |
| `like` | `/v3/review/like` | 评价点赞 |
| `interactionHistoryList` | `/v3/review/interactionHistory` | 互动历史列表 |
| `reviewAdventurer` | `/v3/review/adventurer` | 评价冒险家 |
| `reviewerWritableProducts` | `/v3/reviewer/writableProducts` | 可评价商品 |
| **`ratingTotalSummary`** | `/v3/review/rating-total-summary` | 评分汇总（**已实测**） |
| `reviewerSearchReviews` | `/v3/reviewer-search/reviews` | 评价者搜索评价 |
| `reviewer` | `/v3/reviewer` | 评价者信息 |
| `list` | `/v3/review/list` | 评价列表 |
| `reviewProductWithConditionWithBulk` | `/modular/v1/endpoints/12888/v3/reviewer/reviewProductWithConditionWithBulk` | 批量条件评价商品 |
| `deleteReviewableProduct` | `/v3/reviewer/reviewableProduct/delete` | 删除可评价商品 |
| `reviewerTop` | `/v3/reviewer/top` | 评价者排行 |
| `reviewerReviews` | `/v3/reviewer/reviews` | 评价者评价 |
| `fileUploadInfo` | `/v3/review/file-upload-info` | 文件上传信息 |
| `reviewProductWithCondition` | `/v3/reviewer/reviewProductWithCondition` | 条件评价商品 |
| `modifyTemplate` | `/v3/review/modify-template` | 修改评价模板 |
| `reviewVideoUpload` | `/v3/review/video` | 评价视频上传 |
| `reviewerDisplayImageReset` | `/v3/reviewer/display-image/reset` | 评价者头像重置 |
| `attachedVideoList` | `/v3/review/attachment/videos` | 评价附视频列表 |
| `smartFilters` | `/v3/review-search/smart-filters` | 评价搜索智能筛选 |

> 评价域大量是写操作（save/delete/upload/like），涉及账号态与 PII；本项目只读
> `bestReview` / `rating-total-summary`，且不交付评价正文。

### 5.4 `serviceInfo.sellerReviewUris`（5 条）

| 名称 | 路径模板 | 用途（推断） |
|---|---|---|
| `sellerWriteTemplate` | `/v3/sellerreview/writing-template` | 卖家评价撰写模板 |
| `modifyInfo` | `/v3/sellerreview/modify-info` | 卖家评价修改信息 |
| `save` | `/v3/sellerreview/save` | 保存卖家评价 |
| `evaluationRegistration` | `/v3/seller/evaluation/registration` | 卖家评价登记 |
| `list` | `/v3/sellerreview/list` | 卖家评价列表 |

### 5.5 旅行域（3 + 2 条）

| 名称 | 路径模板 | 用途（推断） |
|---|---|---|
| `OVERSEAS_REGION` | `/v3/travel/booking/overseas/regions` | 海外目的地/区域 |
| `TRAVEL_BOOKING` | `/v3/travel/booking` | 旅行预订入口 |
| `OVERSEAS_HOTEL` | `/v3/travel/booking/overseas/hotels` | 海外酒店 |
| `gatewayLayout` | `/modular/v1/endpoints/34/travel/gateway/layout` | 旅行网关布局 |
| `getProducts` | `/v3/travel/api/v1/products/{productIdOrVendorItemPackageId}` | 旅行商品 |

`travelServiceInfo.minProductId = 100000000000`：旅行商品 ID 的起始区间。

### 5.6 其他下发布局

| 项 | 值 | 说明 |
|---|---|---|
| `notificationServerInfo.domainUrl` | `notification-front-web.coupang.com` | 通知服务域 |
| `notificationServerInfo.landingUrl` | `https://notification-front-web.coupang.com/m/index` | 通知落地页 |
| `webBundleInfo.configUrl` | `https://front.coupangcdn.com/front-web-csr/offline-bundles/offline-bundle-config.<ts>.json` | 离线包配置 |
| `lowCdnUrl` | `https://thumbnail.coupangcdn.com/thumbnails/remote/mlow/image/` | 低清缩略图 CDN |
| `highCdnUrl` | `https://thumbnail.coupangcdn.com/thumbnails/remote/mhigh/image/` | 高清缩略图 CDN |
| `adServiceInfo.view.metrics` | `exposureTime/viewTime: 1–1000` | 广告可见性计量 |

---

## 6. 字段口径与解析坑

| 坑 | 表现 | 处理 |
|---|---|---|
| 金额是二元数组 | `["44,000","원"]` | 去逗号转 int；币种 KRW |
| 折扣是字符串 | `"62%"`，同时有 `discountRateValue: 62` | 去 `%`；优先用数值字段 |
| 商品卡评分数是字符串 | `"(3,018)"` | 去括号/逗号转 int |
| 两个评分指标 | 卡片 `ratingAverage=5.0`；汇总 `ratingScore="4.7"` | 不要混用；分别保留 |
| `totalCount` 会变 | 旧快照 17,711 / 实测 81,426 | 每次抓取读取，不硬编码 |
| 游标不透明 | `122\|20` → `122\|40` | 原样回传，不自行构造 |
| 混合实体 | `entityList` 含 BANNER/LINK_GROUP/DUMMY | 只取 `PRODUCT_VITAMIN` |
| 类目重复 | 478 节点 / 241 唯一 ID | 按 categoryId 去重；保留 parentId |
| `seller` 缺失 | 品牌馆无卖家字段 | 唯一来源是 PDP（受保护），输出 `null` 并标注 |
| 类目标签是上下文 | `category` 来自 CLI，不在品牌馆响应里 | 作为采集上下文标注，不当 API 字段 |
| 全局限流 | bestReview 忽略 productId | 不要当商品评价；不采集 PII |

**9 字段输出映射（`data/products.jsonl`）**

| 输出字段 | 来源 |
|---|---|
| `productId` | `displayItem.id` |
| `name` | `displayItem.title` |
| `options` | `displayItem.itemName` |
| `brand` | CLI `--brand`（采集上下文） |
| `category` | CLI `--category`（采集上下文） |
| `seller` | `null`（PDP 受保护） |
| `listPrice` | `displayItem.originalPrice[0]` → int |
| `salePrice` | `displayItem.salesPrice[0]` → int |
| `discountPct` | `displayItem.discountRate` → float |

附加保留：`itemId`、`vendorItemId`、`ratingAverage`、`ratingCount`（原样清洗后）、
`soldOut`、`thumbnail`。

---

## 7. CLI 与接口对照

```bash
cd crawler
```

| 命令 | 目标接口 | 产物 |
|---|---|---|
| `python3 coupang_crawler.py --sid --live` | `/v3/intro` | 打印 sid；`data/raw/intro.json` |
| `python3 coupang_crawler.py --categories --live` | `/v3/categories/all` | `data/categories.jsonl` |
| `python3 coupang_crawler.py --brand "나이키" --pages 3 --live` | `pages/11/products/brand-shop` | `data/products.jsonl` |
| `python3 coupang_crawler.py --home 2 --live` | `pages/32/home/main` | 预期 `gateway403=1`（受保护） |
| `python3 coupang_crawler.py --reviews --product-id <id> --live` | `bestReview` + `rating-total-summary` | `data/reviews.jsonl`（本地）＋ `raw/rating_<id>.json` |
| `python3 coupang_crawler.py`（默认） | 离线 fixture | `data/products.jsonl`（20 条样张） |
| 任意命令加 `--dry-run` | 不联网 | 打印 URL + 完整签名头计划 |

通用参数：`--signer {oracle,frida,offline,none}`、`--max-retries`、`--timeout`、
`--raw-dir`（默认 `data/raw`）、`--out`（默认 `data/products.jsonl`）。

实测复现（仅 X-Signature；需 KR 出口）：

```bash
export CP_APP_HEADER="COUPANG|Android|15|9.5.1||<fcm>|<uuid>|Y|MI 8|<pcid>|<cart>|XXHDPI|1|0||wifi|-1|||Asia/Seoul|<pcid>||1080|420|-1|1.0|true"
python3 coupang_crawler.py --categories --live --signer none --max-retries 1
python3 coupang_crawler.py --brand "나이키" --pages 3 --category "운동화/의류" --live --signer none --max-retries 1
python3 coupang_crawler.py --reviews --product-id 9727537520 --live --signer none --max-retries 1
```

---

## 8. 证据与数据产物

| 文件 | 内容 |
|---|---|
| `data/raw/intro.json` | 真实 intro 响应（sid 已过期；路由目录来源） |
| `data/raw/categories.json` | 真实类目树（188 KB） |
| `data/raw/brand__…_p1..p3.json` | 真实品牌馆 3 页（Nike） |
| `data/raw/rating_9727537520.json` | 真实评分汇总 |
| `data/raw/reviews_9727537520.json` | 真实 bestReview（含 PII，**不交付**） |
| `data/live_2026-12-03/products_nike_60.jsonl` | 60 条 9 字段商品数据 |
| `data/live_2026-12-03/categories_478.jsonl` | 采集期原始抓取，478 行（未去重；241 唯一 ID）。采集器现默认按 categoryId 去重输出 241 行 |
| `data/live_2026-12-03/rating_summary_9727537520.json` | 评分汇总策展版 |
| `data/live_2026-12-03/FETCH-LOG.md` | 请求日志、发现、数据包说明、复现命令 |

---

## 9. 合规边界

- 仅访问 Coupang 自身的公开商品目录面；无登录、无账号操作、无写操作。
- 低流量：本次 6 个接口、共 8 次请求（含品牌馆 3 页与 1 次 home 探针）。
- PDP / 搜索 / 广告位由 Play Integrity `STRONG` + 硬件 Key Attestation 保护；
  本项目**表征**该边界，不绕过、不伪造硬件证明。
- 评价数据含 `displayName` / `emailToken` / `member` / `accessPasses` JWT；正文与
  作者字段不进入交付物，仅本地留证。
- 抓包中的签名/token 均已过期，仅用于机制分析；代理凭据不入库、不交付。
- `/v3/intro` 下发的路由目录仅做文档编目，不代表对全部路由发起请求。
