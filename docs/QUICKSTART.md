# 快速启动：跑通 Python 采集（30 秒 → 10 分钟）

> 目标：用最短路径拿到 Coupang 公开目录数据。
> 三条路线：**离线 30 秒**（零依赖）→ **dry-run 1 分钟**（不联网看请求）→ **live 真实联网**。
> 所有命令在 `coupang-android-research-report-main/crawler/` 下执行。
> 实测环境：2026-12-03，Python 3.12，韩国移动出口，仅 `X-Signature`（`--signer none`）。

---

## 0. 先选路线

| 你想做什么 | 用哪个模式 | 需要什么 | 耗时 |
|---|---|---|---|
| 马上看到采集结果、改解析/字段 | **offline**（默认） | 只要 Python 3.9+ | 30 秒 |
| 看真实请求 URL、签名头长什么样 | **dry-run** | 只要 Python | 1 分钟 |
| 真实抓品牌商品/类目/评分 | **live + `--signer none`** | 韩国出口 IP + 真实 `CP_APP_HEADER` | 5–10 分钟 |
| 用真机签名抓更多路由 | **live + oracle/frida/offline** | 设备/模拟器或 `libcdssdk.so` | 见 `SIGNING.md` |
| 只想看已采好的结果 | 直接读 `data/live_2026-12-03/` | 无 | 0 秒 |

> `home/main` 已打通：带 app 现签的 `x-cp-s` 即 200（`--signer frida`，见文末
> “首页信息流”一节与 [`HOME-MAIN.md`](HOME-MAIN.md)）。PDP / 搜索带同一令牌仍 403，
> 那两档才是 Play Integrity `STRONG` 边界。

---

## 1. 30 秒：零依赖离线跑通

```bash
cd coupang-android-research-report-main/crawler
python3 coupang_crawler.py
```

实际输出（节选）：

```text
[offline] parsed .../fixtures/brandshop_nike_page1.json
[offline] rCode=RET0000 cards=20 nextPageKey='123|20'

=== collected 20 products -> ../data/products.jsonl ===

field coverage (9 target fields):
  productId      20/20    OK
  name           20/20    OK
  options        11/20    ~~
  brand          20/20    OK
  category        0/20    --
  seller          0/20    --
  listPrice      15/20    ~~
  salePrice      20/20    OK
  discountPct    20/20    OK

data-quality: 0 warning(s)
```

**产物**：`data/products.jsonl`（20 条，9 字段 + 附加字段）。

换输出位置/品牌标签/类目标签（离线只是解析同一份 fixture，brand/category 是标签）：

```bash
python3 coupang_crawler.py --brand "나이키" --category "운동화/의류" --out /tmp/nike.jsonl
python3 coupang_crawler.py --src ../fixtures/brandshop_nike_page1.json
```

---

## 2. 1 分钟：dry-run 看真实请求计划

不联网、不签发、不写文件；只打印 URL + 完整签名头（`X-Signature` 离线计算）。

```bash
python3 coupang_crawler.py --brand "나이키" --pages 1 --dry-run
python3 coupang_crawler.py --sid --dry-run
python3 coupang_crawler.py --home 1 --dry-run
```

输出示例：

```text
[sign] WARNING: CP_APP_HEADER still has <pcid>/<fcm> placeholders — ...
[dry-run] GET https://cmapi.coupang.com/modular/v1/pages/11/products/brand-shop?brandName=...
[dry-run] headers: User-Agent, X-CMG-DCO, X-COUPANG-..., X-Signature, X-Timestamp, ...
[stats] ok=0 retries=0 empty=0 edge403=0 gateway403=0 errors=0
```

> 看到 `WARNING` 是正常的：默认 `CP_APP_HEADER` 是占位符。dry-run 仍能验证 URL 拼接、
> 查询参数编码和签名头组装。实测匿名路由（intro/categories/brand-shop/rating）**不校验
> `X-Signature`**，占位符也能 200；但 `x-cp-s` 路由（home/PDP/search）仍需真实设备值（见 §3.4）。

---

## 3. 10 分钟：真实联网采集

### 3.1 前置条件清单

- [ ] Python **3.9+**
- [ ] `curl_cffi`（Akamai TLS 指纹；不装会退化为 `requests`，大概率 edge 403）
- [ ] **韩国出口 IP**：本地韩国网络，或 `crawler/proxies.txt` 代理池
- [ ] **真实 `CP_APP_HEADER`**（仅 `x-cp-s` 路由需要；匿名路由不校验 `X-Signature`，占位符也可）
- [ ] 二选一签名方式：
  - `--signer none`：只发 `X-Signature`，仅适用于已实测放行的路由
  - `--signer oracle/frida/offline`：产出合法 `x-cp-s`（需要设备或 `.so`）

### 3.2 安装依赖

```bash
cd coupang-android-research-report-main
python3 -m venv .venv && source .venv/bin/activate   # 可选
python3 -m pip install -r crawler/requirements.txt
```

只采集匿名可达路由时，实际必需的是 `curl_cffi`；`frida`/`unicorn` 只在对应签名后端需要。

### 3.3 配置韩国出口（L2）

`crawler/proxies.txt` **不随仓库交付**（gitignored）。放自己的代理，格式：

```text
# host:port:user:pass
mobile-as.example.com:8080:USER:PASS
proxy.example.com:9000:USER:PASS
```

```bash
cd crawler
chmod 600 proxies.txt
python3 proxies.py --check     # 逐个访问 ipinfo.io，打印出口 IP + 国家
```

期望看到 `N/N returned a Korean IP`。`--check` 会联网；代理慢时多等一会。

没有代理也可以：代码在空池时走**直连**，但你的机器必须本身在韩国网络，否则先吃
Akamai edge 403。

### 3.4 配置真实 app 身份（`CP_APP_HEADER`）

`X-Signature` 的唯一输入是 `pcid`（安装级设备 ID，`coupang-app` 第 9 段，
SharedPreferences `wl_pcid`）。实测**匿名路由不校验 `X-Signature`**，默认头里的
`<pcid>/<fcm>/<uuid>` 占位符也能 200；但 `x-cp-s` 路由（home/PDP/search）需要真实
设备值。用你自己设备的真实值：

```bash
export CP_APP_HEADER='COUPANG|Android|15|9.5.1||<fcm>|<uuid>|Y|MI 8|<pcid>|<cart-uuid>|XXHDPI|1|0||wifi|-1|||Asia/Seoul|<pcid>||1080|420|-1|1.0|true'
```

至少替换 `<pcid>`（两处）、`<fcm>`、`<uuid>`、`<cart-uuid>`。也可以直接改
`crawler/signer.py` 里的默认值（仅本地使用，别提交）。

若用真机 oracle 后端：

```bash
adb devices                          # 确认设备在线
export CP_SERIAL=<device-serial>     # 多设备时指定
```

探针 app 与 frida/offline 的详细配置见 `docs/SIGNING.md`。

### 3.5 第一条 live 请求：拿 guest sid

```bash
cd crawler
python3 coupang_crawler.py --sid --live --signer none --max-retries 1
```

成功标志：

```text
[sid] guest session established: 9c42fa...(40 chars)
[raw] saved .../data/raw/intro.json
[stats] ok=1 retries=0 empty=0 edge403=0 gateway403=0 errors=0
```

- 出现 `[sid]` + `ok=1`：出口、TLS 都对了（intro 不校验 `X-Signature`）。
- `EdgeBlocked`：IP 不是韩国 / TLS 指纹不对 → 换代理、装 `curl_cffi`。
- intro 是匿名路由，不校验 `X-Signature`，占位符头也能成功；若仍失败基本是 L1/L2
  （TLS / 韩国出口）问题，而非签名或 `CP_APP_HEADER`。

### 3.6 目标数据一：品牌商品（最常用）

```bash
python3 coupang_crawler.py \
  --brand "나이키" --pages 3 --category "운동화/의류" \
  --live --signer none --max-retries 1
```

实际运行（2026-12-03）：

```text
[live] Korea egress pool: 11 proxies
[live] brand page 1: 20 cards  nextPageKey='122|20'
[live] brand page 2: 20 cards  nextPageKey='122|40'
[live] brand page 3: 20 cards  nextPageKey='122|60'
=== collected 60 products -> ../data/products.jsonl ===
...
[stats] ok=3 retries=0 empty=0 edge403=0 gateway403=0 errors=0
```

**产物**：`data/products.jsonl`（60 条，唯一 productId 60）。
实测该品牌 `totalCount=81,426`，翻页游标每次 +20；页数由 `--pages` 控制。

### 3.7 目标数据二：类目树

```bash
python3 coupang_crawler.py --categories --live --signer none --max-retries 1
```

实际：启发式遍历到 `478` 个含类目的节点，按 `categoryId` 去重后**输出 `241` 个唯一类目**（4 个根）。
**产物**：`data/categories.jsonl`，字段 `{categoryId,name,parentId,depth}`；
完整原始树在 `data/raw/categories.json`。

### 3.8 目标数据三：评分汇总 + 评价

```bash
python3 coupang_crawler.py \
  --reviews --product-id 9727537520 \
  --live --signer none --max-retries 1
```

实际：

- `rating-total-summary`：`ratingCount=3018`、`ratingAverage=5.0`、`ratingScore="4.7"`
  （5★ 2572 / 4★ 243 / 3★ 98 / 2★ 30 / 1★ 75）
- `bestReview`：返回 **全局评价流**（不按 productId 过滤），且含 `displayName` /
  `emailToken` 等 PII 邻近字段

**产物**：`data/reviews.jsonl`（本地，**不要分发**）、`data/raw/rating_<id>.json`。

### 3.9 受保护路由：确认失败即可，不要重试

```bash
python3 coupang_crawler.py --home 1 --live --signer none --max-retries 1
```

实际：

```text
[fatal] GatewayDenied: gateway 403 (route x device-trust admission; Play Integrity STRONG) ...
[stats] ... gateway403=1 ...
```

`home/main` 不带 `x-cp-s` 时是确定性 403，代码 **fail-fast**（不浪费重试）；
`--signer frida` 会现签令牌，因此 200。PDP（卖家字段）与搜索带令牌仍 403，
属于 Play Integrity `STRONG` 边界，本项目不实现。

---

## 4. 目标数据在哪、长什么样

### 4.1 文件

| 文件 | 内容 | 本次实测 |
|---|---|---|
| `data/products.jsonl` | 商品（9 字段 + 附加） | 60 条（live）/ 20 条（offline） |
| `data/categories.jsonl` | 类目节点 | 241 条（按 categoryId 去重） |
| `data/reviews.jsonl` | 评价（本地，PII） | 10 条/次（全局流） |
| `data/raw/intro.json` | intro 原始响应（sid、路由目录） | 1 份 |
| `data/raw/categories.json` | 类目原始树 | 1 份 |
| `data/raw/brand_<brand>_p1..pN.json` | 品牌馆原始页 | N 份 |
| `data/raw/rating_<productId>.json` | 评分原始响应 | 1 份 |
| `data/live_2026-12-03/` | 已策展的实测数据包（无 PII） | 见 `FETCH-LOG.md` |

### 4.2 商品行字段

| 字段 | 示例 | 来源 |
|---|---|---|
| `productId` | `"9727537520"` | `displayItem.id` |
| `name` | `"나이키 에브리데이 …"` | `displayItem.title` |
| `options` | `"화이트, 2세트"` | `displayItem.itemName` |
| `brand` | `"나이키"` | CLI `--brand`（上下文） |
| `category` | `"운동화/의류"` | CLI `--category`（上下文） |
| `seller` | `null` | 需要 PDP（受保护） |
| `listPrice` | `44000` | `originalPrice[0]` 去逗号 |
| `salePrice` | `16300` | `salesPrice[0]` 去逗号 |
| `discountPct` | `62.0` | `discountRate` 去 `%` |

附加：`itemId`、`vendorItemId`、`ratingAverage`、`ratingCount`、`soldOut`、`thumbnail`。

> 金额在响应里是 `["44,000","원"]` 这种「格式化字符串 + 币种」数组；评分数量是
> `"(3,018)"` 字符串；`ratingAverage`（5.0）与 `ratingScore`（"4.7"）不是同一指标。
> 解析坑的完整清单见 `docs/API-REFERENCE.md` §6。

---

## 5. 命令速查表

```bash
cd coupang-android-research-report-main/crawler
```

| 目标 | 命令 | 产物 |
|---|---|---|
| 离线样张 | `python3 coupang_crawler.py` | `data/products.jsonl`（20） |
| 请求计划 | `python3 coupang_crawler.py --brand "나이키" --dry-run` | 仅打印 |
| 拿 sid | `python3 coupang_crawler.py --sid --live --signer none` | `raw/intro.json` |
| 品牌商品 | `python3 coupang_crawler.py --brand "나이키" --pages 3 --live --signer none` | `products.jsonl` |
| 类目 | `python3 coupang_crawler.py --categories --live --signer none` | `categories.jsonl` |
| 评分+评价 | `python3 coupang_crawler.py --reviews --product-id <id> --live --signer none` | `reviews.jsonl` + `raw/rating_<id>.json` |
| 首页（预期 403） | `python3 coupang_crawler.py --home 1 --live --signer none` | 无（fail-fast） |

常用参数：

| 参数 | 作用 |
|---|---|
| `--brand "나이키"` | 品牌名（URL 编码自动处理） |
| `--pages 3` | 品牌馆最多抓几页（20 条/页） |
| `--category "운동화/의류"` | 仅作为输出标签，不参与请求 |
| `--out /tmp/x.jsonl` | 商品输出路径（默认 `data/products.jsonl`） |
| `--raw-dir data/raw` | 原始响应保存目录 |
| `--signer none/oracle/frida/offline` | `x-cp-s` 来源（默认 oracle） |
| `--max-retries 1` | 失败最多再试 1 次（默认 3） |
| `--timeout 60` | 单请求超时秒数 |

> `--signer none` 只对 `X-Signature` 就放行的路由有效（intro / categories / brand-shop /
> rating-summary / bestReview）。`home/main` 额外需要 `x-cp-s`（`--signer frida`）；
> PDP / 搜索即使带令牌也不放行。

---

## 6. 二次开发：换品牌、加页、写进自己的脚本

改品牌/页数/输出：

```bash
python3 coupang_crawler.py --brand "아디다스" --pages 5 --out /tmp/adidas.jsonl --live --signer none
```

在自己的 Python 里调用（复用同一套签名与重试；以下脚本**在仓库根目录**运行）：

```python
import sys
sys.path.insert(0, "crawler")   # 若已在 crawler/ 内运行，改成 "."

from cmapi import CmapClient
from coupang_crawler import parse_page

client = CmapClient(signer="none", retries=1)   # 真实运行前设置 CP_APP_HEADER
payload = client.brand_shop("나이키", page=1)
rows, next_key = parse_page(payload, "나이키", "운동화/의류")

print(len(rows), next_key)     # 20 '122|20'
client.print_stats()           # ok=1 ...
client.close()
```

代码分工：

```text
coupang_crawler.py   CLI / 解析 / 输出（products, categories, reviews）
  └─ cmapi.py        HTTP、sid、403 分类、重试、raw 落盘
       └─ signer.py  X-Signature（离线）+ x-cp-s 后端（oracle/frida/offline/none）
       └─ proxies.py 韩国代理池（轮换）
```

新增路由的模板：在 `cmapi.py` 加一个 wrapper（path + params），在
`coupang_crawler.py` 加 CLI 分支；准入先用 `--dry-run` 验证 URL，再低频率实测。

---

## 7. 常见错误速查

| 现象 | 原因 | 处理 |
|---|---|---|
| `[sign] WARNING: CP_APP_HEADER still has <pcid>...` | 默认占位符（匿名路由**不校验** `X-Signature`，可忽略） | 仅 `x-cp-s` 路由需设真实 `CP_APP_HEADER`（§3.4） |
| `[fatal] SignError: x-cp-s oracle unavailable` | 默认 oracle 找不到设备/探针 | 用 `--signer none`（放行路由）或 `frida/offline`，或设 `CP_SERIAL` |
| `[fatal] EdgeBlocked: edge 403 (Akamai)` | IP 非韩国 / TLS 指纹不对 | `python3 proxies.py --check`；装 `curl_cffi`；换 KR 移动代理 |
| `[fatal] GatewayDenied: gateway 403 ... RET9999` | 路由 × 设备信任拒绝（PDP/home/search） | **不要重试**；换匿名可达路由 |
| `[live] WARNING: no crawler/proxies.txt` | 未配置代理池 | 直连仅在韩国网络可行；否则放 `proxies.txt` |
| `[fatal] SessionExpired: sid not found` | intro 结构变化/被拦 | 看 `data/raw/intro.json`；先解决 403 |
| `[fatal] CmapError: 200 but non-JSON body` | 拿到 HTML 错误页 | 看 raw / 代理；通常是 edge 拦截 |
| `[fatal] CmapError: business error RET....` | 业务码非 RET0000 | 按码排查，不要盲目重试 |
| `ModuleNotFoundError: No module named 'curl_cffi'` | 未装 live 依赖 | `pip install -r crawler/requirements.txt` |
| `--reviews needs --product-id` | 缺参数 | 加 `--product-id <id>` |
| 品牌采集 0 条 | 品牌名不匹配/路由变更 | 换准确品牌名；先 `--dry-run` 看 URL；保存 raw 检查 |
| 输出字段大量为空 | 正常：`category/seller` 不在该接口 | 看 §4.2；`seller` 只能走 PDP（受保护） |

退出码：`0` 成功；`1` 致命错误；`130` Ctrl-C。

---

## 8. 速率、边界与合规

- 当前实现**只在失败时退避**，没有内置 QPS 限速。批量采集请自行在页与页之间
  `sleep`（例如 1–2 秒），控制 `--pages`，不要并发轰炸。
- 只访问公开商品目录面：无登录、无账号操作、无写操作；PDP/搜索/广告位是
  Play Integrity `STRONG` 访问控制边界，不做绕过。
- `bestReview` 含作者昵称/`emailToken` 等 PII 邻近字段：`reviews.jsonl` 只留本地，
  不要分发；交付数据用 `data/live_2026-12-03/` 中已脱敏的产物。
- 代理凭据、`data/raw/` 原始抓包不入库、不交付。
- 仅用于获授权的安全研究与作业评估。

---

## 9. 继续阅读

| 文档 | 内容 |
|---|---|
| `docs/API-REFERENCE.md` | 全接口详解：参数、响应字段、准入矩阵、错误码、字段坑 |
| `docs/API-INVENTORY.md` | 路由总表与 app 内抓包准入矩阵 |
| `docs/SIGNING.md` | X-Signature / x-cp-s 算法与四种签名后端 |
| `docs/SECURITY-MODEL.md` | 8 层防御模型（L1–L8） |
| `docs/ANALYSIS-AND-DESIGN.md` | 目标分析、方案设计、重试/监控/数据质量 |
| `data/live_2026-12-03/FETCH-LOG.md` | 本次实测请求日志与复现命令 |


## 首页信息流（home/main，2026-12-03 打通）

**A. 纯主机（推荐，不接设备出签）—— 一条命令**

```bash
export CP_SO_PATH=/path/to/libcdssdk.so        # APK 的 arm64 split 里
cd crawler && python3 home_offline.py --verify --pages 10
```

等价的老入口（同一套 transport，走 `--signer offline`）：

```bash
export CP_TOKEN_FILE=../fixtures/xcps_live_token.txt   # c4/c7/s6 回放
cd crawler && python3 coupang_crawler.py --home 10 --live --signer offline
```

**B. 设备桥（第一次抓 `coupang-app` 描述符，或做对照）**

```bash
export CP_SERIAL=emulator-5554
python3 crawler/frida_signer/sign_client.py --captured   # 写 crawler/.cache/device_descriptor.json
cd crawler && python3 coupang_crawler.py --home 10 --live --signer frida
# -> data/home_feed.jsonl（92 unique 商品，44 张带价格），data/raw/home_offline_p*.json
```

门槛是 `x-cp-s`：只发 `X-Signature` 仍 403。细节与 A/B 证据见
[`HOME-MAIN.md`](HOME-MAIN.md)。
