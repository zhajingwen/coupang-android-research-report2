# Coupang `x-cp-s` 令牌逆向 — 成果汇总

**目标**:逆向 Coupang Android app(`com.coupang.mobile` 9.5.1)`x-cp-s` 请求头里的 `s1` 签名,
实现**纯 Python**生成。原生实现位于 `libcdssdk.so`(ARM64,OLLVM 控制流平坦化 + 字符串加密 + stripped)。

**环境**:emulator-5554;Frida 17.27.5(frida-compile 打包 frida-java-bridge);rizin 反汇编。

---

## 一句话结论

**`s1` 是无密钥的三段 SHA-256 级联,只依赖公开请求数据——与设备密钥 / keystore / ECDH / AES-GCM 无关。**
这推翻了交付文档此前"s1 是设备绑定"的旧假设。`s1` 的整个算法结构已 100% 逆清,除 `enc` 这一个
字节变换(已有设备 oracle)外,每一环都已复现为纯 Python 并逐字节验证。

---

## `s1` 完整结构(全部逆清)

```
s1   = SHA256(M)
M    = enc(A)[32] ‖ seam[6] ‖ enc(B)[32]          # 70 字节
seam = [encB[2], encB[2]^0x07] + CRC32_le(enc(A) ‖ enc(B))
A    = enc_input_A(path, c3)                        # 纯 Python ✅
B    = enc_input_B(partial)                         # 纯 Python ✅
enc  = 设备无关复现 ✅(Unicorn 仿真 shipped .so,见 enc_full.py;前缀 10 轮已纯 Python 移植,
       数据相关尾部仍在仿真内执行——纯 Python 字节级移植为可选优化,非离线签名前提)
```

> **闭合(2026-12-03)**:`home/main` 路由 `s1` 已**设备无关端到端离线**——
> `SHA256(M)==s1` **16/16**(`crawler/verify_s1_e2e.py`),无需设备 / Frida / 网络。
> 卡住的 `enc_B` 残留定论为 oracle 提取点早读一拍(Unicorn 的 `UC_HOOK_MEM_WRITE`
> 在 store 提交前触发),一行修复即闭合。详见 `docs/HOME-MAIN-BREAKTHROUGH.md`。

无设备密钥、无设备随机。`c4/c7/s6` 是设备 provision 值但**不参与** `s1`。

---

## 各组件状态与证据

| 组件 | 规则 | 验证 | 交付物 |
|---|---|---|---|
| **级联结构** | `s1=SHA256(M)`,`M=enc(A)‖seam‖enc(B)` | SHA256(M)==s1 14/14 | `crawler/s1_cascade.py` |
| **enc 输入 A** | `nz((SHA256(path)^0xbf) ^ repeat4(ASCII(c3末4位)))` | 逐字节 2/2 离线 + 6/6 live | `enc_oracle/enc_input.py` |
| **enc 输入 B** | `s1o=SHA256(partial)`;`encB[i]=nzxor(s1o[i],s1o[31])` | 9/9 live + 3/3 自测 | `enc_oracle/enc_input.py` |
| **6 字节 seam** | `[encB[2], encB[2]^0x07] + CRC32_le(encA‖encB)` | 6/6 | `enc_oracle/s1_assemble.py` |
| **组装 + SHA** | M 拼装 → SHA256 重建 s1 | 从真实 enc 输出重建 s1 1/1 | `enc_oracle/s1_assemble.py` |
| **enc 前缀(10 轮)** | 见下 | 60/60 live + 12/12 离线 | `enc_oracle/enc_prefix.py` |
| **enc 尾部** | 5 趟值合并归约(见下) | 结构完全逆清;pass 1 闭式 31/32×3 | `enc_oracle/ROUNDS.md` |

**运行自测**(均通过):
```
python3 -I enc_oracle/enc_input.py    # 3/3
python3 -I enc_oracle/s1_assemble.py  # 1/1
python3 -I enc_oracle/enc_prefix.py   # 12/12
```

---

## 关键逆向方法(可复用)

1. **定位 SHA 核心**:SDK 自混淆(2287 个运行时解密串),SHA-256 常量表无静态 adrp 引用。
   用 Frida `MemoryAccessMonitor` **监控 K 表内存页**捕获 SHA256 核心(`fcn.00165e78`),
   按 threadId 分组 hook 还原三段级联。
2. **enc 的选择明文 oracle**:hook `0x15e834`(输入填完、轮开始前)覆写缓冲为构造输入,
   在 `0x127d28` 读 enc 输出 → 确定性 oracle,用于逐轮对拍。
3. **"第 4 个哈希"其实不是哈希**:enc 输入 A 的生产者是 OLLVM 平坦化字节循环 `0x1630b8`,
   解码为 `dst[i]=nz(src0[i]^src2[i&3])`(4 字节密钥广播),密钥 = **c3 毫秒时间戳的末 4 位数字(ASCII)**。
4. **尾部净效果隔离**:Stalker 全写轨迹(3232 写)发现**只有 ~40 个写真正改变 32 字节缓冲**,
   其余是临时缓冲 scratch → 尾部真实变换是固定 5 趟流水线。

---

## `enc` 前缀(10 轮,已完全移植)

每轮后有 **no-zero 规则 `if b==0: b=1`**(这正是 s1 各段永不含 0 字节的原因):

| # | 操作 |
|---|---|
| 0 | swap bytes[0]↔bytes[31] |
| 1 | `s[i] ^= K1[i]`(固定密钥) |
| 2 | `s[i] ^= K2[i]`(00..1f 斜坡) |
| 3 | `s[i] = S1[s[i]]`(位置无关 SBOX) |
| 4 | `s[i] = s[i] ^ s[i-1]`(XOR 扩散链) |
| 5 | `s[i] = (s[i]+s[i-1])&0xff`(ADD 扩散链) |
| 6 | 相邻对交换 0↔1,2↔3,… |
| 7 | `s[i] = S2[s[i]]`(位置无关 SBOX) |
| 8 | `s[i] ^= 0xff` |
| 9 | `s[i] = (s[i]+FIB[i])&0xff`(斐波那契 mod256) |

常量/表见 `enc_oracle/decoded_params.json`。

---

## `enc` 尾部(设备无关已闭合;纯 Python 字节级移植为可选优化)

> 下文的逐趟逆向仍是纯 Python **移植**视角。就**离线签名**而言尾部已不再是障碍:
> `enc` 整体跑在 Unicorn 对 shipped `.so` 的仿真里(设备无关),端到端 `SHA256(M)==s1`
> 16/16。把尾部那台排序机器再移植成纯 Python 只是去掉对 `.so` 的依赖,属可选优化。


尾部是一条**单调的"值合并"归约**,对 32 字节缓冲每趟减少不同值个数:**32 → 22 → 12 → 6 → 4**。

| 趟 | PC | 操作 | 状态 |
|---|---|---|---|
| pm_in | — | D 的 byte30↔31 swap | ✅ |
| **pass 1** | `0x1618f8` | `new[i]=max_signed(x[i],x[i+1])`(前向邻居带符号 pairwise-max) | ✅ **闭式,31/32×3 验证** |
| pass 2 | `0x162450` | 全局 sort/gather + coalesce | ⬜ |
| pass 3 | `0x160414` | run-fill 游程平滑(`buf[dst]=buf[src]` 索引传播) | ⬜ |
| pass 4 | `0x162be0` | 缩减 relabel → 4 值 | ⬜ |
| — | — | 字面量 0x06 填充 + CRC32 | — |

- pass 1 是干净的局部闭式(已攻破)。
- **pass 2-4 绑定在一台 OLLVM 反转-排序全局机器**上(`0x162cd8` 的 `buf[i]⇄buf[N-1-i]` ~185 次 +
  8 路重定位跳表 `0x363420`)。scratch 缓冲被确认是**固定掩码**(`06 18 60 80` 2-bit 窗口),不随输入变。
- 完整字节级移植 = 精确复现这台确定性排序网络的比较-交换序列 → 下一步用 tracer 抓其 (i,j) 对重建置换。

**签名路径(已闭合,设备无关)**:`enc` 跑在 Unicorn 对 shipped `.so` 的仿真内
(`enc_full.EncOracle`),输入、seam、assemble 与最终 SHA 全纯 Python。对 `home/main`
路由 `SHA256(M)==s1` **16/16**(`crawler/verify_s1_e2e.py`),无需设备 / Frida / 网络。
把尾部排序机器再移植成纯 Python 可进一步去掉对 `.so` 的依赖(可选优化)。

---

## 面试可强调的点

1. **推翻错误模型**:实测证明 s1 无设备密钥,只依赖公开请求数据(path、c3 时间戳、c1..c8 partial)。
2. **攻破混淆**:在 OLLVM 平坦化 + 字符串加密 + stripped 的二进制上,用动态内存监控定位无静态引用的
   SHA 核心,用选择明文 oracle 逐轮对拍还原 enc 前缀与两个输入生产者。
3. **"第 4 个哈希"的误导**:看似哈希的 enc 输入实为时间戳末 4 位广播 + 自身哈希末字节广播,
   避免了在错误方向上浪费时间。
4. **尾部的结构性刻画**:即便未完全移植,已把一个 3200+ 写的混淆尾部收敛为 5 趟可命名的值合并归约 +
   一台排序机器,pass 1 给出闭式。

---

*证据/轨迹:`enc_oracle/ROUNDS.md`(完整逆向日志)、`*.json`(live 捕获轨迹)、
`enc_oracle/*.py`(纯 Python 交付 + 自测)。原始设备标识(FCM token、UUID、sid、raw partial)
均未写入交付文件;只提交派生/哈希数据。*

---

# 追加（2026-12-03）：`home/main` 打通 —— 门槛是 `x-cp-s`，不是签名算法

之前 `home/main` 实测 403 `RET9999`，被归因为"路由 × 设备信任（Play Integrity）"。
本轮把它打通，结论修正：

**带 app 现签的 `x-cp-s`，主机侧纯 Python 请求即 200 `RET0000`（138 KB 首页数据）；
PDP / search-home 带同一令牌仍 403。**

| 变体（同设备/同出口 IP/同 16 个头） | 结果 |
|---|---|
| 仅 `X-Signature` | 403 `RET9999` |
| `+ x-cp-s`（本条 path 签出） | **200 `RET0000`** |
| `+ x-cp-s`（另一 path 签出） | **200** → 令牌是**设备信任凭证**，不是 per-request MAC |
| PDP(2333) / search-home / viewer/search + 同令牌 | 403 → 更高一档准入 |

两个方法论要点（都可复用）：

1. **别用 `RealCall.request()` 判断"app 发不发某个头"**：那是拦截器链之前的原始
   Request；`x-cp-s` 由 application interceptor 追加，只有 `Response.request()` /
   `Request$Builder.addHeader` 处才看得到。这就是"app 请求头里没有 x-cp-s"的错误来源。
2. **`X-Signature` 的 PCID 是 `coupang-app` 第 9 段**（第 20 段重复），与 17/17 抓包
   复现一致；此前"第 12 段 / 28 段描述符"的说法有误（本项目头为 27 段，第 12 段是 1 位
   序号值），`signer.py` 已改回 `_PCID_FIELD = 9`。更关键的是：2026-12-03 A/B 证明
   **服务端根本不校验 `X-Signature`**（`/v3/intro`、brand-shop 用正确签名 / 垃圾签名 /
   完全不带该头均 `200 RET0000`），所以 PCID 取哪一段对匿名路由准入**没有影响**——它只
   决定客户端复现是否逐字节一致。详见 `data/live_2026-12-03/FETCH-LOG.md` 的 A/B。

工程化配套：`frida_signer/sign_client.py`（**attach** 桥，替代会超时的 spawn；
脚本被销毁自动重连）、`fetch_agent.js`（原生 signer RPC + 在 app 内发 GET）、
`coupang_crawler.py --home N --signer frida`、`selftest_home.py`（离线解析自测）。
详见 `docs/HOME-MAIN.md`，准入矩阵见 `docs/API-INVENTORY.md`。

## 追加 2（同日）：s1 链路 → **完全离线铸签**，端到端 200

`x-cp-s` 的还原不止"结构清楚"，已经是**可离线出签**的水平（本轮复验并接进 CLI）：

```
X-Signature = SHA256(X-Timestamp + PCID 末位数字个字符)          # 纯 Python
x-cp-s      = base64( c1..c9 & s1..s6 )                          # XcpsBuilder（纯 Python）
   s1       = SHA256( enc(A) ‖ seam ‖ enc(B) )                   # 纯 Python + Unicorn 仿真
   enc      = libcdssdk.so 的 in-place 变换                      # enc_full.EncOracle（设备无关）
   c4/c7/s6 = 服务端一次性下发的设备凭据                          # 从已签发令牌回放
```

实测：

| 检查 | 结果 |
|---|---|
| `enc_full.py libcdssdk.so snapenc.json A` | **3/3 byte-exact**（0.4 s/批） |
| 离线铸签 → `GET pages/32/home/main` | **200 `RET0000`**，138 KB |
| `sys.modules['frida']=None` + 拦截全部 `adb` 调用后重跑 | **仍 200**（签名路径不碰设备） |
| `--home 10 --live --signer offline` | 11 次请求，`gateway403=0`，39 unique 商品 |
| `X-Signature` 复算 vs 真机抓包 | `sha256(ts+PCID[-1:])` 与抓到的 `ac69f3ff…` **逐字节一致** |

也就是说：**每次请求现铸的 `x-cp-s` 已不需要设备**。剩下唯一的一次性输入是
`coupang-app` 描述符与 `c4/c7/s6`（抓一次/发一次后缓存）。

### 追加 3：seam 规则修正 + s1 输入推导的边界（2026-12-03）

在 `DeviceSecuritySdk.s(...)` 上做受控签名，并在 native SHA-256 核心（`+0x165e78`, len=70）
hook 抓 70 字节 M，得到：

| 项 | 实测 | 备注 |
|---|---|---|
| `SHA256(M) == s1` | 每次成立 | M 布局 `encA‖seam‖encB` 不变 |
| `seam[2:6]` | `crc32_le(encA‖encB)`，10/10 | 不变 |
| `seam[0]` | `encB[2] ^ 0x02`，10/10（`-2` 仅 7/10，已排除） | 旧文档 `encB[2]` 在这条路径不成立 |
| `seam[1]` | `encB[3] ^ 0x37`，10/10（旧 `^0x07` 为 0/10） | 同上 |

已在 `s1_assemble.build_seam_v2()` 落地（旧 `build_seam()` 保留给 38 条 signData 向量）。

**已闭合(2026-12-03)**:从 `(canonical, c3, partial)` 推导 A/B 输入并复现真机 `s1`
已做到**设备无关端到端 16/16**(`SHA256(M)==s1`,`crawler/verify_s1_e2e.py`)。此前的
"复现不稳定"根因并非 native 内部状态未吃透,而是 oracle 提取点早读一拍——Unicorn 的
`UC_HOOK_MEM_WRITE` 在 store 提交前触发,漏掉 finalize 最后一次写的那个字节(仅当该写
真改变目标字节时暴露,故表现为随机 ~21% 差 1 字节)。改为在 CALLOFF 代码钩子读已提交
缓冲即闭合。seam 规则也泛化为 path-长度相关的闭式(`encB[3]^(len^0x0d)`,见
`crawler/test_seam_parity.py` 38/38)。详见 `docs/HOME-MAIN-BREAKTHROUGH.md`。
网关不校验 s1 与请求的绑定(见 `docs/HOME-MAIN.md` §2 C/D),离线铸签照常 200。
