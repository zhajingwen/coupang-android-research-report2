# `pages/32/home/main` — 打通记录（2026-12-03）

**一句话**：这条路由的墙不是签名算法，而是**准入令牌 `x-cp-s`**。带上 app 自己签出的
`x-cp-s` 后，主机侧纯 Python（`curl_cffi` + 正确头集 + 离线 `X-Signature`）直接拿到
**200 `RET0000` + 138 KB 真实首页数据**。

---

## 1. 之前的结论错在哪

此前 `README.md` / `docs/API-INVENTORY.md` 记录：home/main 在真实请求下 **403 `RET9999`**，
判定为"路由 × 设备信任（Play Integrity STRONG）"的确定性拒绝。两次修正：

| 旧判断 | 实测 | 原因 |
|---|---|---|
| home/main 403 → 设备完整性门槛 | **带 `x-cp-s` → 200** | 那次 live 探测用 `--signer none`，**只发 `X-Signature`**，从未带令牌重测 |
| "app 的 home/main 请求里没有 `x-cp-s`" | app 确实发送 `x-cp-s` | 观测点错了：`okhttp3.internal.connection.RealCall.request()` 返回**拦截器链之前**的原始 Request；`x-cp-s` 由 application interceptor 追加，只有 `Response.request()` 才看得到 |
| `X-Signature` 的 PCID = `coupang-app` 第 9 段 | 第 **12** 段 | 9.5.1 真实描述符 28 段：9 = 去横线 uuid，12 = 数字 PCID；模板里 `|9|<cart>|XXHDPI|<seq>` 的排位与实际相反 |

`signer.py` 的 `_PCID_FIELD` 已改为 `12`（带回退到 9）。

---

## 2. 证据（同一设备 / 同一出口 IP / 同一头集）

设备 `emulator-5554`（Android 14, `sdk_gphone64_arm64`），出口 IP 见 403 body 的 `rand`
尾部（`62.164.143.253`）。所有请求用**同一套 16 个头**、同一 `coupang-app` 描述符、
每次重新计算 `X-Timestamp` / `X-Signature`。

| # | 变体 | 结果 |
|---|---|---|
| A | 不带 `x-cp-s`（仅 `X-Signature`） | **403 `RET9999`**（复现旧结论） |
| B | 带 app 为**本条 path** 签出的 `x-cp-s` | **200 `RET0000`**，`rData.entityList` |
| C | 带 app 为**另一条 path**（`/v3/intro`）签出的 `x-cp-s` | **200 `RET0000`** |
| D | 带 app 为**另一 query**（`apiCall=false`）签出的 `x-cp-s` | **200 `RET0000`** |

**读法**：`x-cp-s` 在准入上扮演的是**设备信任凭证**，不是严格的 per-request MAC——
C/D 说明网关并不把令牌的 `s1`（内部含 path/c3）与本次请求路径逐字节比对。这与
`FINDINGS.md` 的算法结论一致：`s1` 是无密钥的设备侧计算结果，服务端只做令牌整体校验。

**同时验证的边界**（带同一个有效 `x-cp-s` 仍然 403）：

| 路由 | 结果 |
|---|---|
| `/modular/v1/endpoints/2333/sdp/v2/platform/products/{id}`（PDP / seller） | 403 `RET9999` |
| `/modular/v1/pages/43/search-home` | 403 `RET9999` |
| `/modular/v1/endpoints/12384/api/v1/viewer/search` | 200 但 `rCode=RET9999` |

所以 `x-cp-s` 只解开了 **modular 页面**这一档；PDP / 搜索仍是更高一档的准入。

---

## 2.5 更关键的一步：`x-cp-s` **完全离线出签**（无设备、无 Frida）

`FINDINGS.md` 里 s1 链路本来就已还原：`s1 = SHA256(enc(A) ‖ seam ‖ enc(B))`，其中
A/B 输入、seam、CRC 全是纯 Python，唯一的 native 环节 `enc` 已用 **Unicorn 对
`libcdssdk.so` 做确定性仿真**（`enc_oracle/enc_full.py`，本次复验 3/3 byte-exact，0.4 s）。
所以令牌可以**完全在主机上铸**：

```bash
# 1) 取 libcdssdk.so（APK 的 arm64 split 里）
adb shell pm path com.coupang.mobile          # base.apk + split_config.arm64_v8a.apk
adb pull /data/app/.../split_config.arm64_v8a.apk /tmp/split.apk
unzip -j /tmp/split.apk 'lib/arm64-v8a/libcdssdk.so' -d /tmp/cds/
export CP_SO_PATH=/tmp/cds/libcdssdk.so

# 2) c4/c7/s6 是服务端一次性下发的设备凭据，从任一已签发令牌回放
export CP_TOKEN_FILE=../fixtures/xcps_live_token.txt

# 3) 主机侧铸签 + 采集（不碰 adb / frida）
cd crawler && python3 coupang_crawler.py --home 10 --live --signer offline
```

首次仍需要一次 `coupang-app` 描述符（含 PCID）；抓到后缓存在
`crawler/.cache/device_descriptor.json`，之后可以整机不接：

```bash
python3 frida_signer/sign_client.py --captured     # 只跑这一次，把描述符写进缓存
```

> 若 `.so` 版本与设备上的 app 不一致（`enc` 的常量表/调度会变），oracle 自测会失败：
> 先跑 `python3 frida_signer/enc_oracle/enc_full.py "$CP_SO_PATH" \
> frida_signer/enc_oracle/snapenc.json A`，必须 `3/3 exact` 再继续。

**实测（2026-12-03）**：

| 检查 | 结果 |
|---|---|
| `enc` oracle 自测（`enc_full.py so snapenc.json A`） | **3/3 byte-exact** |
| 离线令牌请求 `home/main` | **200 `RET0000`**，138 KB |
| 断掉设备依赖：`sys.modules['frida']=None` + 拦截一切 `adb` 调用 | **仍 200** → 签名路径不碰设备 |
| 连续多次铸签（每次新 `c3`/`c9`） | 均 200（令牌按请求现铸） |

唯一残留的设备产物是 `coupang-app` 描述符（FCM/UUID/**PCID**）与令牌里的 `c4/c7/s6`
——都是**一次性**抓/发一次后写盘缓存（`crawler/.cache/device_descriptor.json`，已
gitignore）。之后整条链路 100% 离线：`X-Signature` 纯函数 + `s1` 纯计算/仿真。

> 交叉印证：`vmp-research-dsh` 项目用两份 smali 补丁把 app 自身修好
> （`encodedQuery()` 拼回 path、`getAlgorithmVersion()` 改 `1.1.0`）后，app 的
> `pages/32/home/main` 也从恒定 403 变 200 —— 与 `xcps.py` 的 canonical 规则
> （path 含 query、`s2 = 1.1.0`）完全一致。

### 2.6 离线 s1 的边界（诚实版）

本轮把"能不能离线铸签"与"s1 是否逐字节等于真机"分开验证了：

| 断言 | 证据 | 结论 |
|---|---|---|
| `enc` 变换（A/B 两个变体）可离线复现 | `enc_full.py` 对捕获向量 **3/3（A）/ 3/3（B）** byte-exact | ✅ |
| `M = enc(A) ‖ seam ‖ enc(B)`，`s1 = SHA256(M)` | 在 native SHA-256 核心（`libcdssdk.so+0x165e78`, len=70）hook 抓 M，逐个签名 `SHA256(M) == s1` | ✅ |
| seam[2:6] = `crc32_le(encA‖encB)` | 10/10 live | ✅ |
| seam[0:2] 规则 | 10/10 拟合为 `encB[2]^0x02`、`encB[3]^0x37`（旧文档的 `[encB[2], encB[3]^0x07]` 在这条路径 0/10） | ✅（已补 `build_seam_v2`） |
| 由 `(canonical, c3, partial)` **推导** A/B 输入 → 得到真机 s1 | 复现不稳定（B 偶中、A 常不中）：native 会自行重算/接管部分状态（如 `c8`、canonical 段） | ⚠️ 未完成 |

**但这不影响打通**：网关并不把 `s1` 与请求绑定（§2 的 C/D 实验：用别条 path 签出的令牌照样 200），
所以"结构/字段/canonical 正确 + 服务器下发的 c4/c7/s6 + 新鲜 c3/c9"就足以出签。
`--signer offline` 走的就是这条：`XcpsBuilder` 用 `enc` oracle 现算一个自洽的 s1，实测 200。

> 换句话说：**算法结构已完全还原，s1 的输入推导仍有一小段 native 内部状态没吃透**；
> 对"取数"没有影响，对"发表级逐字节证明"还差最后一步。

---

## 3. 复现

### 3.1 前置

```bash
# 设备或模拟器上装好 com.coupang.mobile 9.5.1 + frida-server；能 `adb -s <serial> shell`
export CP_SERIAL=emulator-5554

# 真实 `coupang-app` 描述符（含 PCID / FCM / uuid / sid）。两种取法：
#   a) 从设备桥自动抓（推荐）
python3 crawler/frida_signer/sign_client.py --captured
#   b) 手工放进环境变量
export CP_APP_HEADER='COUPANG|Android|14|9.5.1||<fcm>|<uuid>|Y|<model>|<uuid-hex>|<cart>|<dpi>|<PCID>|...'
```

#### `libcdssdk.so` 在哪（`/path/to/libcdssdk.so` 只是占位符）

`libcdssdk.so` 是 app 里那个 ARM64 原生 SDK（`enc` 变换与 `s1` 就在里面）。取法：

```bash
adb shell pm path com.coupang.mobile        # 记下 split_config.arm64_v8a.apk
adb pull <split> /tmp/split.apk
unzip -j /tmp/split.apk 'lib/arm64-v8a/libcdssdk.so' -d crawler/lib/
shasum -a 256 crawler/lib/libcdssdk.so      # 2f11e56fd8ff262ffa2fc06e282730ce19561bc79b8a3115d0804510dcf1628f
```

`home_offline.py` 的解析顺序：`--so` → `$CP_SO_PATH` → `crawler/lib/` → `fixtures/` →
`crawler/.cache/`；都找不到就打印上面这段取法。**同一 build 才安全**：`.so` 换了，
`enc` 的常量表/调度可能变，先跑
`python3 frida_signer/enc_oracle/enc_full.py crawler/lib/libcdssdk.so \
frida_signer/enc_oracle/snapenc.json A`，必须 `3/3 exact`。

### 3.1b 只用 Python：`home_offline.py`（不碰设备）

```bash
cd crawler
export CP_SO_PATH=/path/to/libcdssdk.so        # APK 的 arm64 split
python3 home_offline.py --verify --pages 10
```

它自己完成：`/v3/intro` 取 sid → 每页现筑 `X-Signature` + `x-cp-s`（Unicorn `enc` oracle）
→ 翻 `nextPageKey` → 解析 → 写 `data/home_feed.jsonl` / `data/raw/home_offline_p*.json`。
`--verify` 会拿真机抓包里的 `(X-Timestamp, X-Signature)` 现算比对，并检查
`c8==base32(c3)`、`s2==1.1.0`、`frida` 未被加载。

实测输出（2026-12-03）：

```
[sign] host-side only · PCID=17957745415263935439341 · enc oracles ready in 99 ms · frida loaded=False
[verify] X-Signature(ts=1796274784644, PCID=17957745415263935439341) -> ac69f3ff…  MATCH vs on-wire capture
[verify] PASS
[req] page 1: x-cp-s 720B  1726 ms  -> 200
...
[stats] ok=10 denied=0 other=0 products=92
```

### 3.2 一条命令

```bash
cd crawler
python3 coupang_crawler.py --home 10 --live --signer offline   # 纯主机（推荐）
python3 coupang_crawler.py --home 10 --live --signer frida     # 设备桥（现签，备选）
```

- `--signer offline`：主机侧铸签（`xcps.XcpsBuilder` + Unicorn `enc` oracle），**不碰设备**。
- `--signer frida`：attach 到 app 取原生签名（`sign_client.py` + `fetch_agent.compiled.js`），
  用于第一次抓 `coupang-app` 描述符，或作为离线路径的对照。
- 输出：`data/home_feed.jsonl`（9 字段 schema + 首页扩展字段），`data/raw/home_p*.json`
  原始响应。
- 期望：`home page N: K products ...`，`[stats] ok=… gateway403=0`。

> 不带 `--signer frida`（即 `--signer none`）时，本条路由**仍然 403**——这就是历史结论的
> 来源，现在它是可复现的对照组。

### 3.3 纯离线自测（无网络、无设备）

```bash
cd crawler
python3 -I selftest_home.py     # fixtures: 骨架页 + 信息流页 -> PASS
```

---

## 3.9 服务端“降级”与限流（2026-12-03 16:40 起实测）

16:40 之后，本机对 `home/main` 与 `recommendation/feeds` 一律 **403 `RET9999`**，
而 `/v3/intro`、`/v3/categories/all`、brand-shop 仍 **200**。排查结论：

| 现象 | 说明 |
|---|---|
| **app 自己也 403** 且界面弹出 `일시적으로 사용자가 증가하여 서비스 접속이 원활하지 않습니다`（“用户激增，暂时无法访问”） | 同机、同 IP、同证书、同令牌 —— 与我们的请求无关 |
| 换 KR 代理 IP（211.36.152.137 等）仍 403 | 不是纯 IP 封禁 |
| 用 app 现签令牌、app 内 OkHttp 发同一请求 | 仍然 403 |
| 只发 app 式分页参数（`curPage`+`lastViewTypes`+`cartSessionId`） | 偶尔 **200**，随后又被限 |

**判读**：这是网关对 feed 路由的**降级/限流**（与请求量正相关，我们的高频回放把它压下去了），
不是签名、参数或 TLS 指纹问题。`home_offline.py` 现在遇到 403 会先探两条基线路由：

```
[diagnose] baseline OK (/v3/intro=200, /brand-shop=200) -> the gateway is shedding load
           on the feed routes … Wait a few minutes; retrying hard makes it worse.
[403] stop: server-side load-shedding, not a signing/param problem.
```

想强试：`--keep-retrying`；想换出口：`--proxy`（`crawler/proxies.txt` 的 KR 池）。
**正确的做法是降温**：停一段时间再跑，或换一台设备凭证（`coupang-app` 描述符 + c4/c7/s6）。

顺带记一条：**裸 `?apiCall=true` 现在会被拒**（app 冷启动那条也是 403），app 实际用的是
`?curPage=N&cartSessionId=…&apiCall=true&lastViewTypes=…`，`home_offline.py` 已按此形状发送。

---

## 4. 请求 / 响应

```http
GET /modular/v1/pages/32/home/main?apiCall=true&cartSessionId=<sid> HTTP/1.1
Host: cmapi.coupang.com
x-cp-s: <base64 令牌>          ← 准入的关键
X-Timestamp: <ms>
X-Signature: SHA256(X-Timestamp + PCID 末 N 位)   # N = PCID 末位数字
x-view-name: /home
coupang-app: COUPANG|Android|14|9.5.1||…
```

| 参数 | 必填 | 说明 |
|---|---|---|
| `apiCall` | 是 | `true` |
| `cartSessionId` | 建议 | 访客 sid（`/v3/intro`） |
| `nextPageKey` | 翻页 | 首页游标是 `\|S1`，之后是 protobuf base64 长串 |
| `requestType=prefetch` | 否 | 启动预取变体（app 冷启动第一条请求） |

**响应骨架**

```
rData.entityList[]      # 每页 4~6 个实体
rData.nextPageKey       # 下一页游标（|S1 起步）
rData.pageUUID / requestPosition / nextUrl / requestUris / expiresAt
rData.requestUris.asyncProductUris  # 例：lapsePromotionWidgetData 端点
```

**实体类型（匿名会话实测）**

| type | 内容 |
|---|---|
| `UWIDGET_ENTITY` | banner 轮播（`widget.widgetId=data.viewPagerItems`） |
| `LINK_GROUP` | 快捷宫格（`viewType=QUICK_GRID_CATEGORY`） |
| `BANNER` | 单图 banner |
| `DUMMY` | 占位（`asyncUrlKey` 指向异步 widget 数据） |
| `DYNAMIC_TEMPLATE` | **商品轮播**：`template.variableFacade.carouselItemVariableFacades[].variableMap` |
| `ON_SCREEN_GHOST_LOG` | 曝光日志（无内容，可跳过） |
| `LINK` | 后续请求地址（例 `/modular/v1/endpoints/1/recommendation/feeds`） |

**商品卡字段**（`variableMap`）

```
productId, itemId, vendorItemId, productTitle, mainImage,
starRating, starRatingCount, discountRate("24%"),
deliveryBadgeV2 / deliverySpeedTag, actionMoveSdpDetail(coupang://product?pId=…)
```

**注意**：首页商品卡**不含价格**（`salesPrice` / `originalPrice` 均为 0 出现）。价格由模板
渲染或 PDP 提供；brand-shop 的 `PRODUCT_VITAMIN.displayItem` 才有 `originalPrice`/`salesPrice`。
`parse_home()` 因此对同一条 schema 的 `listPrice/salePrice` 留 `null`，并加 `source` 字段
区分 `home_feed` 与目录卡。

匿名会话的首页信息流偏稀疏：骨架页 + 部分屏有 1 个商品轮播。实测 `--home 10`：
第 2/5/6 页各有 15/15/8 张卡，其余页只有 banner 与曝光日志；跨页去重后
**92 张卡 / 92 unique**（`home_offline.py` 主机铸签），两种卡片形态：
`variableMap` 轮播 37 张（评分/折扣/角标/深链），`onClickProductUnit…action.data` 55 张
（**带 `salePrice`**，如 `18,900원`）；合计 `salePrice` 44/92、`starRating` 37/92、
`discountRate` 24/92、深链 92/92。`X-COUPANG-ACCEPT-LANGUAGE: ko-KR` 时标题为韩文。登录/有画像的会话会下发更多轮播。

---

## 5. 工具与代码位置

| 文件 | 作用 |
|---|---|
| `crawler/frida_signer/sign_client.py` | **attach** 版签名桥（不 spawn，自动重连），`sign()/captured()/fetch()` |
| `crawler/frida_signer/fetch_agent.js` (+`.compiled.js`) | Frida agent：调原生 signer、在 app 内发 GET、从 `Request$Builder.addHeader` 抓真实 `coupang-app` / `x-cp-s` |
| `crawler/signer.py` | `X-Signature`（PCID 字段 12）、`--signer frida` 走 attach 桥 |
| `crawler/cmapi.py` | `home_main()`、403 分型、`nextPageKey` 原始文件命名（长游标哈希化） |
| `crawler/coupang_crawler.py` | `--home N` 采集 + `parse_home()`（骨架 / 信息流两种卡片）、输出 `data/home_feed.jsonl` |
| `crawler/selftest_home.py` | 离线解析自测（fixtures） |
| `fixtures/home_main_skeleton.json` | 真实骨架页（`nextPageKey="\|S1"`，0 商品） |
| `fixtures/home_feed_page2.json` | 真实信息流页（15 张商品卡） |

---

## 6. 坑

1. **别用 `RealCall.request()` 判断"app 发不发某个头"** —— 那是拦截器链之前的视图。
2. **Frida `spawn` 在热模拟器上经常超时**（`TimedOutError`）；本仓库改为
   `adb am start` + **attach**，并带脚本销毁后的自动重连。启动后 ~1.5 s 再 attach，
   过早 attach 会 `SIGSEGV` 掉 app。
3. **`nextPageKey` 是超长 base64**，别直接当文件名（`Errno 63`）；`cmapi._save_raw()`
   已做截断 + 哈希。
4. `x-cp-s` 有新鲜度：每次请求现签，不要复用超过数分钟的令牌。
5. 首页轮播是**广告位**（`personalized_ads`），商品 `productId` 与会话/曝光相关，
   不同会话结果不同；做对比实验要固定 sid 或固定时间窗。
