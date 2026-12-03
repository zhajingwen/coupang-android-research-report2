# `enc` decoded architecture

Recovered by a chosen-plaintext oracle + a per-write memory-snapshot tracer
(`cptc.js`). The first **290 writes are a straight-line prefix** (identical
instruction sequence for every input); the tail that follows branches on data.

`enc` is an **in-place byte cipher**. A 32-byte input hash is loaded into a stack
buffer and rewritten round by round. **After every round a no-zero rule is applied:
`if byte == 0: byte = 1`** — which is why the two SBOX rounds are never fed a zero
byte (observed: value 0 never appears at an SBOX input across thousands of samples).

## Straight-line prefix — FULLY DECODED, verified 60/60 byte-exact

Pure-Python port: **`enc_prefix.py`** (offline self-test 12/12 vs `prefix_vectors.json`).

| # | native pc | operation (then `nz(x)=x or 1`) |
|---|---|---|
| 0 | `+0x15e988/98c` | swap `bytes[0]` ↔ `bytes[31]` |
| 1 | `+0x15e9cc` | `s[i] ^= K1[i]`  — `K1 = abcdef12345678901f2e3d4c5b6a798801102332455467768998a0b1c2d3e4f5` |
| 2 | `+0x15e874` | `s[i] ^= K2[i]`  — `K2 = 00 01 02 … 1f` (index ramp) |
| 3 | `+0x15e8f4` | `s[i] = S1[s[i]]`  — position-independent SBOX (256/256 extracted) |
| 4 | `+0x15ea5c` | `s[i] = s[i] ^ s[i-1]`  (XOR diffusion chain, `s[-1]=0`) |
| 5 | `+0x15ea28` | `s[i] = (s[i] + s[i-1]) & 0xff`  (ADD diffusion chain, `s[-1]=0`) |
| 6 | `+0x15e94c/950` | permutation: swap adjacent pairs `0↔1,2↔3,…,30↔31` |
| 7 | `+0x15e920` | `s[i] = S2[s[i]]`  — position-independent SBOX |
| 8 | `+0x15e9f8` | `s[i] ^= 0xff`  (bitwise NOT) |
| 9 | `+0x15e8c8` | `s[i] = (s[i] + FIB[i]) & 0xff`  — `FIB` = Fibonacci mod 256 |

The result after round 9 is `state289`. All constants/tables in `decoded_params.json`.

## Tail macro-structure — characterized (writes 289 … ~3200, data-dependent length)

`enc` in full is a **large iterated block cipher**: ~3200 writes total, and the
total count **varies with the input** (observed 2682 vs 3221 for two inputs). The
prefix above is only its first 10 rounds. Measured macro-structure:

- **23 full-buffer rounds** (count ≥31). Most **reuse the prefix primitives**
  (`15e9cc`/`15e874` XOR-keys, `15e8f4`/`15e920` SBOXes, `15ea5c` XOR-chain,
  `15ea28` ADD-chain, `15e8c8` ADD-Fib) in varied orders, plus a few new ones
  (`161874`, `1618b4`, `1618f8`, `162acc`). `161874`/`1618b4` were **identity in
  sampled runs** → applied conditionally (data-dependent whether they mutate).
- **Two ~1500-write data-dependent dispatch loops** between the round-blocks
  (`+0x162450` controller + `+0x161ec8`/`+0x161eb0` with variable per-iteration
  counts, and `+0x1619c8`/`+0x1619f0` branches). These single-byte-write loops are
  the bulk of the tail and the real wall.
- Ends in the **reducing SBOX** → low-entropy output (e.g. `7474740606…`).

So a byte-exact port of the full tail is a substantial, multi-session cryptanalysis
effort (decode each dispatch loop's data-dependent logic + the loop/termination
counts), distinct from the now-complete prefix.

## `enc`'s 32-byte input A — FULLY CRACKED, pure Python (2026-11-30)

The "4th hash" is **not a hash at all**. The producer is the OLLVM control-flow-
flattened byte loop at `+0x1630b8..+0x1630dc`, decoded to:

```
dst[i] = nz( src0[i] ^ src2[ i & ~(x10 ^ i) ] )     ; x10 = 3  ⇒ index = i & 3
```

(the `cmp/csel/bic/bic/orr` block is a disguised XOR with the **no-zero rule**:
when the two bytes are equal it emits the value, not 0.) With `x10 = 3` the src2
index collapses to `i & 3`, i.e. a **4-byte key broadcast** over all 32 bytes. The
inputs, read live from the loop's own registers/memory and verified byte-exact
against the oracle-proven enc input (the `+0x15e834` pre-round buffer, for which
`enc(A) == M[0:32]`):

```
encA = nz( src0 ^ repeat4(k) )
  src0 = SHA256(path[::-1]) XOR [0x00, 0x66×31]      # byte0 unchanged, bytes 1..31 ^ 0x66
  k    = ASCII( str(c3)[-4:] )                        # LAST 4 DIGITS of the c3 ms timestamp
```

`k == str(c3)[-4:]` confirmed on **6/6** signings (e.g. c3=…241985 → "1985",
c3=…337274 → "7274"). Pure-Python port + offline self-test: **`enc_input.py`**
(2/2 byte-exact vs live). `enc` input A now needs **only public request data
(path + c3), no device**.

Capture-time nuance: the path-hash buffer is reversed in place, so some runs read
the equivalent *forward* form `src0 = SHA256(path) XOR [0x00, 0xbf×31]`; both
reproduce that run's live input (`enc_input.py` exposes `variant=`). Which is
canonical server-side is the one remaining detail to pin.

## `enc`'s 32-byte input B — FULLY CRACKED too (2026-11-30)

The second enc input (`M[38:70] = enc(B)`) was isolated by hooking the enc entry
`+0x15e830` and dumping each distinct in-place buffer at first touch (two buffers:
A at the one stored to `[sp+0xf8]`, B to `[sp+0x150]`). B's raw input, verified
byte-exact (9/9), uses the SAME `+0x1630b8` no-zero-XOR producer but a *self-keyed*
mask instead of a timestamp:

```
s1o  = SHA256(partial)            # FORWARD (the 370-byte c1..c8 SHA, confirmed 4/4)
encB[i]  = nzxor( s1o[i], s1o[31] )   # every byte XORs the hash's OWN last byte
encB[31] = s1o[31]                    # last byte unchanged
```

No timestamp is mixed into B. Pure-Python port + self-test: `enc_input.py`
(`enc_input_B`). Also pinned here: the canonical A form is the **forward** one —
the buffer `enc` actually consumes equals `SHA256(path) ^ [0,0xbf*31] ^
repeat4(c3[-4:])` (the reversed/0x66 reads were the in-place-reversal race).

## 6-byte seam `M[32:38]` — FULLY DECODED (2026-11-30, verified 6/6)

Decoded from `+0x127cb0..+0x127d08` and confirmed byte-exact:

```
seam = bytes([ encB[2], encB[2] ^ 0x07 ]) + crc32_le( encA ‖ encB )
```

- `M[32:34]` = `encB[2]` and `encB[2]^0x07`. The native loads a halfword `VV` from
  `[sp+0x36a]` (= `enc(B)[2]` duplicated) and emits `[V, V^7]` after its bit-fiddle.
- `M[34:38]` = little-endian **CRC-32 of `enc(A) ‖ enc(B)`** (the `blr` with
  `w2=0x20` feeding `w24`).

So the seam carries **no extra request data** — it is a pure function of the two
enc outputs. Pure-Python: `s1_assemble.py` (`build_seam`), self-test reconstructs
a live `s1` from the enc outputs (seam + CRC32 + SHA256) 1/1.

## The whole `s1` is now mapped

```
s1   = SHA256(M)
M    = enc(A)[32] ‖ seam[6] ‖ enc(B)[32]
seam = [encB[2], encB[2]^0x07] + crc32_le(encA ‖ encB)
A    = enc_input_A(path, c3)      # pure Python ✅
B    = enc_input_B(partial)       # pure Python ✅
enc  = prefix (10 rounds ✅) + data-dependent tail (⬅ ONLY unported piece)
```

No device key, no device randomness. Deliverables: `enc_input.py` (A+B, 3/3),
`s1_assemble.py` (seam+assembly+SHA, 1/1), `enc_prefix.py` (enc prefix, 12/12).

## The one remaining computational blocker

**Port `enc`'s data-dependent tail** — the ~23-round iterated cipher + 2 dispatch
loops (the ~2400-write bulk), for BOTH native variants (A uses dispatch `w2=3`,
B uses `w2=7`; the device oracle computes only the A-variant). Everything else in
the `s1` chain is pure Python and verified.

## Tail finalizer stage — decoded (2026-11-30)

The tracer PCs `161874`/`1618b4`/`1618f8` are **not separate round functions** — they
are instruction addresses inside ONE finalizer/reducer function (entry ~`0x16182c`,
`ret` at `0x16192c`). Decoded structure:

```
w22 = len (w1)                       ; the reducer's byte count
buf20 = malloc(len); buf21 = malloc(len)
loop i: buf20[i] = (i even) ? src[i]
                            : op(buf20[i-1], src[i])   ; running transform, odd/even split
running-max block  : buf21[i] built with csel ...,gt  (pairwise max) + ldrsb SBOX (x21 table)
pairwise-max loop  : out[i] = max(a[i], b[i])          ; 1618e4..1618fc, csel gt
literal fill       : strb #6 into dst  (0x161820 / 0x16191c)   ← source of the `06`-dominant output
free(buf20); free(buf21)
dispatch           : adrp 0x363000 + 0x420 ; ldr x10,[tbl, w9*8] ; br x11
                     ; 8-entry RELOCATED jump table @ 0x363420 → mode-dependent branches (w1 selector)
```

So the low-entropy enc output (`7474740606…`) comes from this **reducing finalizer**:
running/pairwise **max** operations + signed-byte **SBOX** lookups + **literal 0x06**
fills, behind an **8-way relocated jump-table dispatch** (the per-mode/variant branch
mechanism). A byte-exact port of the full tail must still decode all 8 jump-table
branches + the two ~1500-write dispatch loops — a large OLLVM de-obfuscation effort,
distinct from the now-complete structural map of s1.

## ★ Tail's NET effect on the 32-byte buffer — traced (2026-11-30)

Full Stalker per-write state trace (cptc.js, 3232 writes). Decisive finding:
**of 3232 tail writes, only ~40 actually mutate the 32-byte enc buffer** — the rest
are scratch on malloc'd temp buffers (swaps/sorts at 162cd8-162d14 = `buf[i]⇄buf[N-1-i]`
reversals on a temp, only incidentally snapshotted). The buffer's real tail transform
is a SHORT op-sequence, and it reaches a **fixed point** partway: every full-buffer
"round" after the reduction is identity (chg=0).

Net BUF_LO tail ops, in order (prefix output D = `acaf1ccb…2cbd53`):
1. `162450`/`161df4` — swaps on the last ~3 bytes (finalizer buffer setup).
2. `1618f8` ×15 — the finalizer **pairwise-max** pass (changes 15 positions).
3. `162450` (32-byte rewrite) — full-buffer map → run-structured state.
4. `160414` ×16 — **run-fill**: each write makes a byte equal a neighbour, growing
   equal-value runs.
5. `162be0` (32-byte rewrite) — a **position-independent reducing SBOX**. On the traced
   input it realised `{20→29, 29→43, 43→62, 62→06, 5f→62, 08→06}` (every occurrence of
   a value mapped identically). This is the final low-entropy collapse.
6. singles `15f598/160e2c/16141c` — fix up individual bytes between passes.

Final output `2929294343434343626206…060606`. So the tail = {temp-buffer sort/reverse
machinery} feeding **pairwise-max + run-fill + reducing-SBOX** passes on the 32-byte
state. Remaining to port byte-exact: decode how passes 3–5 derive their fill/substitution
values from D (via the temp-buffer max/sort), and confirm the op-sequence is input-stable
(next: compare tail change-PC sequences across inputs). Trace: scratchpad/fridaproj/wstA.json.

## Tail op-sequence is input-STABLE; passes are content-dependent relabels (2026-11-30)

Compared tail change-PC sequences across 3 inputs: the structure is identical —
`162450/161df4 swaps → 1618f8 pairwise-max → 162450 (32B rewrite) → 160414 run-fill →
162be0 (32B rewrite)`. Only the per-pass change COUNT varies (how many positions happen
to differ), not the op order. So the tail is a fixed 5-pass pipeline.

Crucially, `162be0` is **NOT a static SBOX**: its value map differs per run
(`{20→29,29→43,43→62,62→06,…}` one run, `{…→5f,→61,→6a,→26,06}` another). The output
values are **derived from D's own content**. Combined with the temp-buffer sort/reverse/max
machinery (1473 scratch writes), the tail computes a **content-dependent canonical form of
D** — a sort / rank / run-fill / relabel reduction, not table lookups. That ranking logic
(decoded from the temp-buffer ops) is the remaining byte-exact-port work; the pipeline
shape and the 32-byte-buffer touch-points are now fully mapped.

## Tail relabel = selected-D-bytes + 0x06 fill, via index-array propagation (2026-11-30)

Empirical (D=true diffused prefix output → final), 3 pairs: final[i] is NOT a function
of D[i] (same D-value → different final), so it is position+global dependent, not an SBOX.
But the final's run VALUES are a few bytes **selected from D** (e.g. {29,43,62} ⊂ D) plus
the literal **0x06** the finalizer writes as fill. So the tail = "pick certain D bytes,
propagate them into runs, fill the rest with 0x06, relabel."

Disasm of the run-fill store: the tracer's `160414` snapshot is really the store at
**`0x160400  strb w8,[x0,x10]`** preceded by `0x1603f0 ldrb w8,[x0,x8]` ⇒ **`buf[dst]=buf[src]`**,
a byte **propagation/copy** driven by index variables (x8 src, x10 dst from loop state),
with another computed jump `0x16043c br x9`. So run-fill is index-array byte propagation.

Net: the tail is a data-dependent **canonicalization** (select → propagate into runs →
0x06-fill → relabel) implemented as an OLLVM-flattened function with **multiple jump
tables** (0x363420, br at 16043c/16195c/162d2c…). A byte-exact port needs the index-array
derivation (next attack: capture the propagation src/dst index sequence live and test it
against argsort(D)/rank(D)). Structurally complete; exact port is a deep de-flattening job.

## Copy loop (0x1603f0/160400) = in-place run-compaction on post-pairwise-max intermediate (2026-11-30)

Live capture of (src_idx, value, dst) at the copy loop (`ldrb w8,[x0,x8]` @0x1603f0 →
`strb w8,[x0,x10]` @0x160400, same buffer base = the enc buffer). Finding: it reads
src_idx running 3..31 (non-decreasing, STALLS on repeats → produces runs, SKIPS some
indices) and writes dst = 1..29 sequentially. E.g. run0 src seq
`3,4,5,6,7,8,9,9,9,12,13,14,15,16,17,17,17,20,21,22,23,24,24,26,27,28,28,28,31`.
So it is an **in-place run-compaction / redistribution**. Crucially `value ≠ D[src_idx]`
— the buffer it reads has ALREADY been through the earlier passes (pairwise-max etc.), so
the copy loop operates on an intermediate, not on D.

⇒ The tail is a genuine **multi-pass chain** that must be ported pass-by-pass in order:
`D → (1618f8) pairwise-max → (160400) run-compaction → (162be0) relabel → 0x06-fill`.
Each pass is OLLVM-flattened with its own jump table. Next sub-target: decode the
pairwise-max (1618f8) exact element pairing — it builds the intermediate the copy loop
consumes, so its values are the first unexplained link. Captures: idxstalk.json, idx2.json.

## ★★ COMPLETE per-pass decomposition of the tail (2026-11-30)

Isolated every pass's output state from the full trace. The tail on the 32-byte buffer is
a **monotone value-coalescing reduction** — each pass merges values into fewer/longer runs,
strictly lowering the distinct-value count:

| stage | op | state (run0) | #distinct |
|---|---|---|---|
| D (prefix out) | — | acaf1ccb…2cbd58 | 32 |
| pm_in | last-2-byte swap of D (same multiset) | acaf1ccb…2c58bd | 32 |
| after 1618f8 | **pairwise-max** (15 pos) | af1c1ccb012020ec…5858bd | 22 |
| after 162450(32B) | full rewrite (coalesce) | 1c202001202929…5862621c | 12 |
| after 160414 | **run-fill / smoothing** (~30 single writes) | 2020202929…6262621c→…0808 | 6 |
| after 162be0(32B) | **reducing rewrite** → FINAL | 292929434343…060606 | 4 |

(plus 162450/161df4 swaps and the literal-0x06 finalizer fill.) Distinct values fall
32→22→12→6→4. Each coalescing pass is its own OLLVM-flattened transform; simple
max/neighbour closed forms do NOT reproduce a pass in isolation because the passes
compose (the copy loop reads a 2-passes-later intermediate, not D).

**Verdict on the byte-exact port:** the tail is a hardened, data-dependent canonical-form
reducer. Its STRUCTURE is now fully reversed (5-pass pipeline, per-pass boundaries,
multiset trajectory, index-array run-compaction, 0x06 fill, jump tables). A byte-exact
pure-Python port means decoding each of the 4 coalescing passes' exact flattened rule — a
large, methodical de-obfuscation effort, unlike the closed-form wins on inputs A/B, seam,
and prefix. The practical signer path remains the hybrid: device oracle for `enc`, pure
Python for everything else (enc_input.py, s1_assemble.py, enc_prefix.py). Per-pass states
for continued work: wstA.json; copy-loop indices: idx2.json / idxstalk.json.

## Pass 1 of the tail CRACKED: forward signed pairwise-max (2026-11-30)

With per-pass boundaries isolated, pass 1 (`0x1618f8`) has a clean closed form, verified
byte-exact on run0:

```
after1618f8[i] = smax(pm[i], pm[i+1])   for i in 0..30 ;  [31] = pm[31]
smax(a,b) = a if signed(a) >= signed(b) else b      # bytes compared as int8
pm = D with bytes[30],[31] swapped (the 162450/161df4 setup swaps)
```

i.e. a **forward signed pairwise-max with the right neighbour** (removes local minima;
32→22 distinct). Earlier max hypotheses failed only because they were tested across 3
composed passes; on the isolated pass-1 boundary it matches exactly.

Pass 2 (`0x162450` 32B rewrite, 22→12 distinct) introduces a value (0x08) absent from its
input ⇒ it mixes in the **second scratch buffer at BUF_LO-0x20** (the finalizer mallocs two
buffers; buf21 built via a signed-SBOX `ldrsb [x21,·]`). Capturing the dual-buffer trace
(cptc2.js, 64 bytes from BUF_LO-0x20) to resolve pass 2's other operand.

## Pass 2+ are global sort/gather, not local ops; scratch is a fixed mask (2026-11-30)

Dual-buffer trace (main at BUF_LO, scratch at BUF_LO-0x20). The scratch buffer stays
constant through the tail: `00*6 ff 00  (06 18 60 80)×4  02 00*7` — a fixed **mask pattern**
(`06,18,60,80` = adjacent 2-bit windows), NOT data-dependent on D.

Pass 2 (`0x162450` 32B rewrite) is NOT a local neighbour op: e.g. out[1]=0x7f sources from
input positions 14/15 (far away), and the run structure gathers values from across the
buffer. This matches the temp-buffer **reversal/sort machinery** at `0x162cd8-162d14`
(`buf[i]⇄buf[N-1-i]`, ~185 iters) seen earlier. So:

- **Pass 1 (1618f8)** = clean LOCAL forward signed pairwise-max ✅ (closed form, verified).
- **Passes 2–4 (162450/160414/162be0)** = GLOBAL sort/gather + relabel driven by the
  OLLVM reversal-sort machine; no local closed form. Porting them means reproducing that
  sort/rank exactly (the hard core).

Net progress: 1 of 4 coalescing passes has a verified closed form; the other 3 are pinned
to a global sort/rank mechanism. Dual trace: dual.json.
