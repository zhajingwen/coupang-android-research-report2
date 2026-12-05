# Request Signing — Reverse Engineering & Pure-Python Reproduction

Coupang signs every `cmapi` request with **two independent headers**. This documents
how far each can be reproduced in code, with every claim validated against a live
token captured from the app's own signer on an instrumented emulator
(`sdk_gphone64_arm64`, Android 14, software keystore).

---

## 1. `X-Signature` — fully reproduced in pure Python ✅

```
X-Signature = SHA-256( X-Timestamp + pcid.takeLast( lastDigit(pcid) ) )
```
Keyless. The only input is the PCID (a device install id, `coupang-app` field 9).
Implemented in `crawler/signer.py::sign_x_signature`, matched 17/17 against on-wire
captures. Run `python3 crawler/signer.py` to reproduce.

> **Server-side enforcement — none (verified 2026-12-03).** The 17/17 match above is a
> faithful reproduction of what the *client* sends; it is **not** evidence that the
> server checks the value. A live A/B on `/v3/intro` and brand-shop returned `200
> RET0000` with a correct signature, a garbage 64-hex value, and with the
> `X-Signature`/`X-Timestamp` headers removed entirely. So on the anonymous routes
> X-Signature gates nothing — admission there is L1 (TLS) + L2 (KR IP).

---

## 2. `x-cp-s` — structure reproduced; `s1` now closed **device-free** end-to-end

> **Update (2026-12-03) — `s1` is fully reproduced with no device.** The sections below keep
> their period-accurate caveats about `enc` "not yet ported"; those are now **superseded** for
> the `home/main` route: `s1` is reproduced **end-to-end without a device, Frida, or network —
> 16/16**, `SHA256(M)==s1` on every fixture vector.
> - `enc`'s two inputs (A, B) are reproduced in **pure Python** (`enc_oracle/enc_input.py`).
> - `enc` itself runs in a **pure-Unicorn emulation of the shipped `libcdssdk.so`**
>   (`enc_oracle/enc_full.py`) — device-free oracle. *Not* a from-scratch Python port (the
>   data-dependent tail still executes as native code under the emulator), but needs **no
>   device and no Frida**: the `.so` is all that's required.
> - seam, assembly, final SHA-256 are pure Python (`enc_oracle/s1_assemble.py`); the seam is a
>   path-length-dependent closed form (`crawler/test_seam_parity.py`, 38/38).
> - The last wall — a `~21%` "off-by-one-byte" in `enc(B)` — was an oracle *extraction* bug (a
>   Unicorn write-hook read firing before the store committed), **not** a missing-state/
>   device-binding gap. One-line fix; see `docs/HOME-MAIN-BREAKTHROUGH.md §8`.
>
> Verify device-free: `python3 crawler/verify_s1_e2e.py` → `SHA256(M)==s1` 16/16.
> (Needs the shipped `libcdssdk.so`; defaults to `crawler/lib/libcdssdk.so`, set `$CDSSDK_SO`
> to override. The Frida RPC signer below remains a valid alternative, no longer *required*.)

`x-cp-s = base64( "c1=..&c2=..&...&s6=.." )`. A real decoded token:

```
c1=1                      c2=1.0.1                c3=1795957274648 (epoch ms)
c4=<123B server ciphertext>   c5=com.coupang.mobile   c6=9.5.1
c7=<91B EC P-256 pubkey SPKI>  c8=1k8jmae0o           c9=12 (counter)
s1=<32B SHA-256 cascade>  s2=1.1.0                s3=<8B>   s6=<65B EC point>
```

### 2a. Deterministic fields — reproduced in pure Python, VERIFIED ✅
`crawler/xcps.py` rebuilds these and `validate_against()` checks them against the
live token. Both non-trivial derivations verified byte-exact:

| Field | Derivation | Verified |
|---|---|---|
| `c8` | `Long.toString(c3, 32)` (base-32 of the timestamp integer) | `1k8jmae0o == 1k8jmae0o` ✅ |
| `s3[0:4]` | `LE( CRC32(path) )` — **path must include the query** | `531c6227 == 531c6227` ✅ |
| `c1,c2,c5,c6,s2` | constants | ✅ |
| `c3` | epoch ms | ✅ |
| `c9` | monotonic counter (+1 per signing, anti-replay) | ✅ |

```
$ python3 crawler/xcps.py
RESULT: PASS — deterministic fields reproduced in pure Python
```

The `s3` finding also explains an app bug the research exploited: a repackaged app
that signs the path **without** its query produces an `s3`/`s1` the server recomputes
differently → 403. Signing `path + "?" + query` (algorithm version `1.1.0`) → 200.

### 2b. The canonical string `s1` authenticates (14 segments, `|`-joined, empty→`-`)
```
method | host | path(+query) | coupang-app | x-coupang-font-scale | x-coupang-app-request
       | x-cp-app-req-time | x-coupang-target-market | x-coupang-app-name | x-cp-app-id
       | x-cmg-dco | x-coupang-origin-region | x-coupang-accept-language | authorization
```

### 2c. The `s1` core — cracked to a KEYLESS SHA-256 cascade 🔓
Live native instrumentation **overturned every earlier hypothesis in turn**: s1 is
**not** Java JCA, **not** `ECDH + AES-GCM` over a keystore key, and — the final
correction — **not keyed at all**. s1 is a **three-stage plain-SHA-256 cascade over
public request data**, with no secret, no device key, no nonce-from-hardware.

**How it was located.** libcdssdk statically links SHA-256 (init constants `6a09e667…`
at `0x108120`, K-table at `0x10859c`) but is self-obfuscating — no `adrp` on disk *or*
in a runtime memory dump references the constant page, so static xrefs find nothing. A
**Frida `MemoryAccessMonitor` on the K-table page** caught the SHA-256 core the instant
it ran (`pc = base+0x165f70`), pinpointing the transform at `fcn.00165e78`. Hooking it
and dumping `(input, len, output)` for every call, grouped per signing by thread id,
exposed the whole cascade.

**The cascade (verified byte-exact against 14 live signings, `crawler/s1_cascade.py`):**
```
H0 = SHA256( canonical_headers   reversed byte-wise )   # call 1  — matches hashlib 14/14
H1 = SHA256( partial_token c1..c8 reversed byte-wise )  # call 2  — matches hashlib 14/14
s1 = SHA256( serialize(H0, H1) )                         # call 3  — SHA256 relation 14/14
```
- The SHA-256 core consumes the canonical/partial in **reverse byte order** (an
  obfuscation); `SHA256(canonical[::-1])` reproduces `H0` exactly in Python.
- The serialized buffer `M` is **70 bytes** and `SHA256(M) == s1` was verified for
  every sample. Its layout was then resolved dynamically (§2d): `M = enc(A)[32] ‖
  seam[6] ‖ enc(B)[32]`, where `M[0:32] == enc(A)` **with no byte-swap** (correcting an
  earlier "byte-reversal" reading), and `enc` is an obfuscated, **unkeyed** byte encoder.
- Disproof of "keyed hash": 400 `SHA-256` concatenations + 32 `HMAC` candidates failed
  because the real construction is this *nested* cascade feeding a bespoke `enc`, not a
  single keyed hash.

**What this means.** s1 uses **no AndroidKeyStore key, no ECDH, no AES-GCM** — the prior
"keystore-bound token" model was disproven by measurement, and the `enc` transform itself
carries **no embedded key** (proven by the chosen-plaintext oracle in §2d). The only
per-device token fields are `c4`/`c7`/`s6` (server-*provisioned*, echoed, not used for
s1). **Caveat (honest):** `enc`'s 32-byte input is an internal hash that is **not** any of
the three SHA-256 calls hooked above (it carries per-signing entropy they don't), so the
*full* input-derivation chain from public request data is reverse-engineered in mechanism
but **not yet reproduced end-to-end** — "fully device-independent" is therefore asserted
for the transform, pending that last input-chain step.
>
> **[Superseded 2026-12-03]** That input chain is now reproduced in **pure Python** (both A
> and B, `enc_input.py`); the `enc` input carries no per-signing entropy beyond `path`/`c3`/
> `partial`, and `home/main` `s1` is reproduced **device-free end-to-end, 16/16**
> (`crawler/verify_s1_e2e.py`). "Fully device-independent" is now demonstrated, not merely
> asserted — see §2's update box and `docs/HOME-MAIN-BREAKTHROUGH.md §8`.

### 2d. `enc` — dynamically reverse-engineered; a chosen-plaintext oracle, no shortcut
Static decompilers (Ghidra 12.2 + JDK, rizin — both installed) are **defeated by hardened
OLLVM**: `size = 4772 B`, only ~88 B linearly recoverable, every call via a runtime-computed
pointer (`ldr x8,[x28,#imm]; add x8,x8,x23; blr x8`), so rizin reports `realsz 88, num-bbs 2`
and no usable pseudocode. So `enc` was lifted **dynamically** instead, and its mechanism is
now fully characterized:

- **In-place multi-round byte transform.** The 32-byte input hash is written into a stack
  buffer (`[sp+0xf8]`, a **fixed address across RPC signings**) at `+0x1630dc`, then rewritten
  **in place for ~12+ rounds** by a cluster of functions at `+0x15e8xx`/`+0x162xxx`. Early
  rounds add a baked **round-key constant** (`abcdef1234567890 1f2e3d4c5b6a7988 …`, visible
  because a zero input leaves the key as the state); the **final round `+0x162be0` is a
  position-independent reducing SBOX** that collapses the working alphabet to ~3 values
  (e.g. `7c→06, 68→7c, 24→7c`) — which is why `M`'s bytes look so low-entropy.
- **Chosen-plaintext oracle built.** A Frida agent hooks the first transform touch
  (`+0x15e834`), overwrites the freshly-filled input buffer with **any chosen 32 bytes**, and
  reads `enc(chosen)` at the final-SHA call site (`+0x127d28`). This turns an opaque obfuscated
  routine into a queryable function. Determinism and injection both verified.
- **No algebraic shortcut — all tested and disproven** with the oracle: not a stateless SBOX
  (same input byte → different output by position), not rank/sort-based (equal-rank inputs
  differ), not value-shift-invariant, not multiset/permutation-equivariant (swapping two input
  bytes changes only a local output cluster). `enc` is a genuine **data-dependent** mixer: its
  per-input control flow varies (observed 37–55 state-changing writes for different inputs).

**Status.** A byte-exact pure-Python port of `enc` is therefore a full **round-by-round
reconstruction of data-dependent control flow** — tractable with the oracle + the memory-
snapshot tracer, but a large effort, not a one-shot. The in-process native signer (below)
supplies s1 today; `s1_cascade.py` proves `SHA256(M)==s1`; and the RE tooling
(`crawler/frida_signer/enc_oracle/`) makes `enc` fully queryable for the remaining decode.

### The breakthrough that made the above measurable
Frida 17 **removed the built-in Java bridge**, so `Java` is undefined in a plain agent
— which defeated every initial hook attempt and masqueraded as "anti-Frida RASP".
The fix: build the agent with **`frida-compile` bundling `frida-java-bridge`**. With a
working bridge, the app runs fine under Frida, `generateSignature` hooks cleanly, and
native `Interceptor` hooks on `GS`/`libcrypto` confirm the finding above.
(`crawler/frida_signer/agent.js` → prebuilt `agent.compiled.js`.)

### A working host-side signer — the oracle, done right ✅
Because the real signer runs correctly in-process, we expose it over **Frida RPC**:
`crawler/frida_signer/frida_sign.py` calls the app's own
`SignatureGeneratorImpl.signData(path, …)` and returns a **valid `x-cp-s` (code 0)**
for any path — programmatically, **replacing the fragile `am broadcast` + logcat
oracle**. Verified end-to-end, and each produced token re-validates through the
pure-Python layer (`xcps.validate_against` → c8 OK, s3-CRC OK).

```
$ python3 crawler/frida_signer/frida_sign.py /v3/intro
code   : 0  (0 = success)
x-cp-s : YzE9MSZjMj0xLjAuMSZjMz0...  (len 708)
verify : c8 OK, s3-CRC OK (deterministic fields reproduced in pure Python)
```

### Architecture (clean seam)
`xcps.py::XcpsBuilder` assembles the **entire token in pure Python** and takes s1 as an
injected `s1_signer(canonical) -> bytes`. `s1_cascade.py` already implements the two
pure-Python stages (`H0`, `H1`); the callback is the in-process native signer only for
the final keyless `serialize()`. Because s1 is keyless, porting `serialize()` makes s1
pure Python with **no device dependency at all** — the seam is exactly the right shape.

---

## Honest bottom line
- `X-Signature`: **100% pure Python** (keyless SHA-256).
- `x-cp-s`:
  - **structure + all deterministic fields** (`c8`, `s3`-CRC, canonical, packing)
    reproduced in pure Python and **validated against live tokens**;
  - **`s1` cracked to a keyless 3-stage SHA-256 cascade** over public data
    (`SHA256(canonical[::-1])`, `SHA256(partial[::-1])`, then `SHA256(serialize(…))`),
    verified byte-exact against 14 live signings (`s1_cascade.py`). The earlier
    "ECDH + AndroidKeyStore" **and** the interim "native secret key" readings were both
    **disproven by measurement** — s1 has **no secret and no device binding**;
  - a **programmatic host-side signer** (Frida RPC into the real native signer) also
    produces valid tokens, replacing the oracle hack.
- Remaining for a from-scratch pure-Python s1: port the **70-byte keyless
  `serialize(H0,H1)`** (OLLVM-flattened native; no decompiler available locally). The
  other token fields still need the device-*provisioned* `c4`/`c7`/`s6` — but those are
  issued values, not secrets, and are unrelated to s1.
