# 个性化首页 `/modular/v1/pages/32/home/main` 打通报告

**日期**: 2026-12-03  ·  **目标应用**: `com.coupang.mobile` 9.5.1  ·  **主机**: `cmapi.coupang.com`
**结果**: ✅ 个性化首页返回 **HTTP 200 / `rCode=RET0000` / `성공`**，取得真实数据（骨架 + 商品 + 分页）。

---

## 1. 概要

个性化首页 `/modular/v1/pages/32/home/main` 是登录态可无、设备信任要求低的首页信息流。本次在既有
`x-cp-s`/`s1` 与 `X-Signature` 逆向成果之上，补齐了对该路由的签名验证与实际取数，端到端打通。

四条真实请求全部 200，数据存 `data/home_feed_live_*.json`：

| 文件 | 大小 | 内容 |
|---|---|---|
| `home_feed_live_0.json` | 137 KB | 布局骨架（`UWIDGET_ENTITY`/`BANNER`/`LINK_GROUP`）+ `rData.requestUris.asyncProductUris`（商品懒加载入口）|
| `home_feed_live_1.json` | 61 KB | `DYNAMIC_TEMPLATE` 含 ~15 个商品 |
| `home_feed_live_2.json` | 55 KB | `UWIDGET_ENTITY` 含 ~33 个商品 |
| `home_feed_live_3.json` | 4 KB | `curPage=2` 分页 |

全部带 `nextPageKey`/`nextUrl`，可继续翻页；`asyncProductUris` 可异步拉全量商品。

---

## 2. 签名体系回顾（与本次相关的部分）

- **`X-Signature`** = `SHA-256(X-Timestamp + pcid.takeLast(lastDigit(pcid)))`，纯 Python 可复现（`crawler/signer.py::sign_x_signature`）。
- **`x-cp-s`** = base64 的 `&`-KV（`c1..c9` + `s1..s6`）。其中：
  - `c1=1, c2=1.0.1, c5=com.coupang.mobile, c6=9.5.1` 常量；`c3`=epoch-ms；`c8`=`Long.toString(c3,32)`；`c9`=单调计数；`s2=1.1.0`；`s3`=`LE(CRC32(path)) ‖ nonce`。
  - **`c4`(~123B 设备密文) / `c7`(P-256 SPKI 公钥) / `s6`(65B EC 点)** 是设备provisioned，绑定具体 install。
  - **`s1`** = 32B，`s1 = SHA256(M)`，`M = enc(A) ‖ seam ‖ enc(B)`（见 `s1_assemble.py`）。`enc` 为 `libcdssdk.so` 内 OLLVM 字节密码，device-free 下用 Unicorn oracle 跑（`enc_full.EncOracle`）。

---

## 3. 本次关键发现

### 3.1 `enc_A` oracle 在 home/main 上**确实泛化**（纠正旧结论）

旧 memory 记"enc_A oracle 不泛化（长 canonical 下 Unicorn 发散）"。**实测推翻**：在 `emulator-5554`
对 home/main 实机签名，用 device 真实 `A_in` 喂 `OfflineS1.enc_A` → **字节精确 PASS**
（`crawler/verify_s1_homemain.py`，Stage 0）。旧担忧（源于 brand-shop 200B canonical）在 home/main 未命中。

### 3.2 `s()` 的 arg0 是 **path**，不是 14 段 canonical

`DeviceSecuritySdk.s(arg0, arg1, ts, bool, ver)` 实机捕获显示 **arg0 = `/modular/v1/pages/32/home/main?apiCall=true`（43B，即 path 本身）**，不是 `method|host|path|…` 的 14 段串。
因此 **`s1` 只绑定 path + partial(c1..c8)，完全不绑 `coupang-app`/`x-cmg-dco` 等 header 值**。
- `enc_input_A(path, c3, variant="reversed") == device A_in`（Stage 0 验证 True）。
- `live_headers.py` 把 `canonical` 传给 `s1()` 是命名混淆；home/main 下 `canonical==path` 恰好无害。

### 3.3 `partial` 构造已确认

`partial` = token 自身 `c1..c8` 用 `&` 连接（370B），**== app 真实 arg1**（`verify_s1_v2.py`：`rebuilt==real` True）。

### 3.4 离线端到端 `s1` 仍差一公里（**已闭合，见 §8 修复 1–4**；下文为当时状态）

> ⚠ 本节是攻关中途的记录；现已**完全闭合**（端到端设备无关 16/16，`SHA256(M)==s1`），详见 **§8**。

`SHA256(assemble_M(encA, encB)) != token s1`（`verify_s1_v2.py` FAIL）。根因：
- `hook_both.js` 读 `*(sp+0xf8)@CALLOFF` 的 **`M[38:70]` 在 home/main 是指针脏数据**（`enc_oracle/TAIL-ANALYSIS.md` line 477 早已记此坑），且 `SHA256(device M) != s1`（Stage 0）。
- 38/38 的 `M = encA‖seam‖encB` 布局只在 `/v3/ablist` 向量上验过；home/main 的真 M 需从 **SHA256 core @ `+0x165e78` 的输入**捕获，才能逐层定位是 `enc_B` oracle、`seam[0:2]` 还是 M 布局在该路由上不同。
- `enc_A` 侧完全正确；缺口在 **B 链/组装**。这是后续 polish，不阻塞取数。

### 3.5 install 绑定（live fire 的决定性约束）

`x-cp-s` 的 `c4/c7/s6` 绑定设备密钥。`vmp-research-dsh/.../hfetch.py` 的 frozen `coupang-app` 来自
**真机 MI 8 / `Asia/Shanghai` / SERIAL `9dddab12`**，与 `emulator-5554` **不是同一 install**。
服务器会校验 `x-cp-s`(c4/c7) 与 `coupang-app`(pcid) 的一致性，**混用必被拒**。
→ 必须**同 install 整套**签名+头一起用。

---

## 4. 实际打通的管线（自洽、绕开离线签名缺口）

因 3.4 离线签名未闭合、3.5 要求整套同 install，采用"**抓取 app 自己构造的完整请求头 → KR 代理原样重放**"：

1. **`crawler/grab_home_headers.py`** — `am start` 拉起 app → `attach(pid)` → 加载 okhttp hook
   `frida_signer/cap_grab.compiled.js`（hook `okhttp3.internal.http.CallServerInterceptor`，在请求链末端、头已齐时 dump）→ `adb input swipe` 下拉刷新触发 app 自发 home/main → 抓到**整套自洽请求头**（`coupang-app` + `x-cp-s` + `X-Signature`，同 emulator install，Android 14 / `sdk_gphone64_arm64` / `ko-KR`）→ 存 `data/home_request_capture.json`（28 个 cmapi 请求，含 4 条 home/main）。

2. **`crawler/replay_home.py`** — 对每条 home/main，用**它自己的完整 URL + 自己的 headers 原样**经
   `crawler/proxies.txt`（QuantumProxies KR）重放。关键：`x-cp-s` 的 `s3=CRC32(path)` 与 `enc_input_A(path)` 都绑 path，**不可换 path**；`X-Timestamp`/`c3` 时效窗口约数分钟，抓完尽快重放。

环境要点：app 冷启动慢 → `frida.spawn` 超时，改 `am start .../.activity.SplashActivity` + `pidof` + `attach(pid)`。

---

## 5. 复现步骤

前置：`emulator-5554` 在线 + `frida-server`(root) 运行 + app 9.5.1 已装 + host `frida` 17.x + KR 代理有效。

```bash
# (A) 抓取 app 自发的完整 home/main 请求头（自洽同 install）
python3 crawler/grab_home_headers.py          # -> data/home_request_capture.json

# (B) 尽快经 KR 代理原样重放，取真实个性化首页
python3 crawler/replay_home.py                # -> data/home_feed_live_*.json  (期望 STATUS 200)
```

签名研究验证（可选，需实机）：
```bash
python3 crawler/verify_s1_homemain.py   # Stage 0: OfflineS1.enc_A(A_in)==device encA -> PASS
python3 crawler/verify_s1_v2.py         # 离线端到端（当前 FAIL，缺口见 3.4）
```

frida agent 重新编译（如需）：
```bash
# 需 node + 本地 node_modules/frida-java-bridge（见下）
frida-compile crawler/frida_signer/cap_grab.js -o crawler/frida_signer/cap_grab.compiled.js
```

---

## 6. 本次新增/变更文件

**代码（`crawler/`）**
- `verify_s1_homemain.py` — Stage 0：实机签名 + 用 device `A_in/B_in/M` 分层校验 `OfflineS1`（证明 enc_A 泛化）。
- `verify_s1_v2.py` — 用 `s()` 真实 `partial` 做纯离线端到端 `s1` 诊断（定位 B/组装缺口）。
- `grab_home_headers.py` — hook okhttp 抓 app 自发 home/main 完整请求头。
- `replay_home.py` — KR 代理原样重放，取个性化首页数据。

**frida agents（`crawler/frida_signer/`）**
- `cap_s.js` / `cap_s.compiled.js` — hook `DeviceSecuritySdk.s` 抓真实 `(path, partial, token)` + rpc `sign(path)`。
- `cap_grab.js` / `cap_grab.compiled.js` — hook `CallServerInterceptor` 抓发往 cmapi 的完整请求头。
- `hook_both.compiled.js` — 既有 `enc_oracle/hook_both.js` 的编译产物（返回 device `A_in/B_in/M`）。
- 编译依赖：`frida-java-bridge`（frida 17 移除内置 Java bridge）。本次用临时 node 项目 `npm install frida-java-bridge@7.1.0` 后 `frida-compile`。

**数据（`data/`）**
- `home_feed_live_0..3.json` — 真实个性化首页响应（商品为公开信息）。
- `home_request_capture.json` — ⚠️ **敏感**：含设备身份凭据（有效 `x-cp-s`/`c4`/`c7`、`coupang-app` 内 FCM token、设备 UUID、`pcid`、`sid`）。**勿分发/提交**；仅供本机复现。

**文档/记忆**
- 本文件 `docs/HOME-MAIN-BREAKTHROUGH.md`。
- 自动记忆 `home-main-progress.md`（并修正了 `live-data-access` 的 enc_A 旧论断）。

---

## 7. 未闭合项 / 后续

1. ~~**纯离线 device-free 签名闭合**~~ ✅ **已完成（见 §8）**：home/main 端到端设备无关复现 token s1，
   16/16（`SHA256(M)==s1`），无需实机触发即可签名。
2. **商品全量抓取**：顺 `rData.requestUris.asyncProductUris` 异步拉每个 widget 的完整商品，并沿
   `nextPageKey`/`nextUrl` 翻页，归一化成商品 schema（参考 `coupang_crawler.py` 的 brand-shop 归一化）。
3. **时效/自动化**：`grab → replay` 串成一步（抓完立即重放），缩短 `c3` 时效窗口风险。

---

## 8. 纯离线签名攻关进展（2026-12-03，真 M 捕获逐层定位）

用 `crawler/frida_signer/enc_oracle/cap_shaM.js`（hook SHA256 core `+0x165e78`，签名
`sha256(x0=msg, x1=len, x2=out)`；**len=70 的调用输入即真 M，输出即 s1**）抓到 home/main
的 **ground-truth M**（16 条，`SHA256(M)==device s1` 自证），对 `OfflineS1` 逐层 diff，定位并
修复了两处此前不知道的"home/main 泛化"差异。驱动脚本 `crawler/verify_s1_shaM.py`。

### 修复 1 — enc-input 哈希方向由 c3 奇偶门控（A/B 统一）
native SHA core 会对输入缓冲做**就地反转**；用哪个方向由该次签名的 **c3 毫秒时间戳奇偶**决定：

> **c3 偶 → 正向 `SHA256(x)`；c3 奇 → 反向 `SHA256(x[::-1])`**，**同一规则**同时作用于
> `enc_input_A`（path 哈希）与 `enc_input_B`（partial 哈希）。

逐层验证于 16 条真 M。设备自己也是两种都出（取决于 c3），**离线签名器自己选 c3** 即可确定方向。
见 `enc_input.variant_for_c3()`，`OfflineS1.s1()` 自动套用。
（修正：旧 `enc_input_B` 固定正向、旧判断"enc_A 对长 canonical 不泛化"——实为方向选错，非发散。）

### 修复 2 — seam[1] 的 XOR 常数是 path 长度，不是固定 0x07
`seam = [ encB[2], encB[3] ^ K, crc32_le(encA‖encB) ]`，其中

> **K = len(path) ^ 0x0d**（path 为被签字符串的字节长度）。

6 条不同 path 全部命中：`/v3/ablist`(10)→0x07、home/main(43)→0x26、lapse 异步端点(56)→0x35、
brand-shop(55)→0x3a、home/main 无 query(30)→0x13、`/v3/ablist?x=1`(14)→0x03。
**旧的"固定 0x07"只是 len=10 的 `/v3/ablist` 的巧合（10^0x0d==0x07）**，与 38/38 ablist 向量零回归。
见 `s1_assemble._seam_const() / build_seam(encA,encB,path)`。离线自测 `crawler/test_seam_parity.py` → 38/38。

### 修复 3 — enc_input_A 的 no-zero 规则是 nzxor，不是 nz(a^b)（A 层闭合）
用**无 Stalker 的逐轮捕获**（`cap_rounds.js`：enc_B/enc_A 每轮 FIRSTXF 抓 buflo(32) + SHA core 抓真
encB/encA + token）拿到 device 的 enc 输入与逐轮状态，发现 3/24 的 A 层失败处 `enc_input_A` 恰好算出
`0x01`（= `nz(0)`），而 device 是真实公共值（如 0x36/0x31）。根因：producer 的 no-zero 规则是

> **`out[i] = nzxor(src0[i], k[i&3])`**：当 `src0[i]==key` 时取**公共值**（native `cmp/csel/bic/bic/orr`），
> 不是 `nz(a^b)` 的 1。只在某字节与其密钥字节碰撞时（约几签一次）暴露。

改 `nz(a^b)→nzxor` 后 **enc_input_A == device enc_A 输入 24/24**，A 层端到端 100%（ablist 自测零回归）。
见 `enc_input.enc_input_A`。

### 修复 4 — enc_B 提取点早读一拍（**完全闭合，端到端 16/16**）
前三处修复后 `OfflineS1.s1()` 曾停在 **~79%/次**，失败只剩 enc_B finalize 的 ~15-25% 输入“差 1 字节”。
一度误判为“enc_A/enc_B 分离快照丢失设备栈上相邻布局（`x0_A=x0_B+0x20`），finalize 经 `sp+0x80` 指针数组
读到陈旧邻域”，并准备把两者合进同一片共享内存重构 `enc_full.py`。**该前提是错的**——深挖插桩推翻了它：

- **分歧只在取数时刻，不在仿真**。进入 finalize(`+0x161930`) 时 oracle 的 `buflo[0:32]` 与设备**逐字节相同**
  （`prerev 20/20`）；把仿真跑到 `CALLOFF`(`+0x127d28`) 处直接读缓冲，4 个失败向量**全部匹配**（trace 实证）。
- **真正根因是一行提取 bug**：`enc_full.py` variant-B 原在 `UC_HOOK_MEM_WRITE` 回调里 `uc.mem_read(buflo,32)`
  取“最后一次 enc-window 写”。但 **Unicorn 的写钩子在 store 提交之前触发**，于是快照**漏掉了 finalize 最后
  一次 store 写入的那个字节**。只有当这最后一次 reversal store 真改变目标字节时才暴露（否则是 no-op 巧合），
  故表现为“随机 ~21% 差 1 字节”。这也解释了此前“全程强制 encA 到 `buflo[0x20:0x40]` 仍 0/4”——**与邻居无关**。
- **修复**：variant-B 改为在 `CALLOFF` 代码钩子里读**已提交**的缓冲（`enc_full.py` 的 `enc()` B 分支）。
  enc_B 的仿真本身一直字节精确；finalize 虽确是 OLLVM 展平的比较驱动置换（`ldrsb`+`cmp`+`csel` 经 `+0x363420`），
  但其输入既与设备相同，输出自然相同。
- `snapenc_B.json` 原 run0/run4 的 `encout` 也是旧早读法抓的陈旧值（idx30 `06`→`08`、idx27 `06`→`62`），已订正，
  variant-B 自测恢复 **5/5**。

> **结果（完全闭合）**：对 `fixtures/home_main_M_vectors.json` 16 条，设备无关地 oracle 造 encA/encB → `assemble_M`
> → `SHA256`：**encA 16/16、encB 16/16、M 16/16、`SHA256(M)==s1` 16/16**。home/main 纯离线签名 **100%**，
> 无需设备、无需自选 c3 重试、无需 capture-replay 兜底（这些仅作历史记录保留）。
> e2e 复现脚本见 scratchpad `e2e16.py`。

### 新增文件
- `crawler/frida_signer/enc_oracle/cap_shaM.js` — 真 M + token + arg1 partial 一次性捕获 agent。
- `crawler/frida_signer/enc_oracle/cap_rounds.js` — 无 Stalker 的 enc_A/enc_B 逐轮状态捕获（快）。
- `crawler/frida_signer/enc_oracle/cap_prerev.js` — 反转入口 `+0x161930` 的缓冲/长度捕获。
- `crawler/verify_s1_shaM.py` — Stage 2 逐层验证器（driver）。
- `crawler/test_seam_parity.py` — 无设备离线回归（seam + M 布局）38/38。
- `fixtures/home_main_M_vectors.json`（16 条真 M，仅 enc 输出+哈希，无设备 ID）、
  `fixtures/seam_len_vectors.json`（6 path 的 seam/K）。
- 代码改动：`enc_input.py`（`enc_input_A` nz→**nzxor**、`enc_input_B(variant=)`、`variant_for_c3`）、
  `s1_assemble.py`（`build_seam/assemble_M` 带 path，`_seam_const`）、`s1_signer.py`（parity 自动）、
  `enc_full.py`（variant-B 提取点改到 CALLOFF，修复 4）、`verify_s1_e2e.py`（设备无关 e2e 回归 16/16）。
- 方法论沉淀：修复 4 的调试流程（“测量 vs 计算”判别法 + Unicorn 写钩子提交时序坑）已整理为 skill
  `.claude/skills/oracle-divergence-debug/`，含本案例的逐级复盘 `references/coupang-enc-b.md`。
