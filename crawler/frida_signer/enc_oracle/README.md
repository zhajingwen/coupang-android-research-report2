# `enc` oracle — dynamic reverse-engineering of the s1 byte encoder

Static decompilers (Ghidra 12.2, rizin) are defeated by hardened OLLVM on
`libcdssdk.so` (`fcn @ +0x127d2c`: 4772 B, `realsz 88`, runtime-computed call
targets). This directory holds the **dynamic** tooling that reverse-engineered the
`enc` transform behind `s1` and turned it into a queryable oracle.

## What `enc` is (established here)

`s1 = SHA256(M)`, `M = enc(A)[32] ‖ seam[6] ‖ enc(B)[32]`, `M[0:32] == enc(A)` (no
byte-swap). `enc` maps a 32-byte input hash → 32 low-entropy bytes by an **in-place,
multi-round, data-dependent byte transform**:

- input hash written to a stack buffer `[sp+0xf8]` at `+0x1630dc` (buffer address is
  **stable across RPC signings** — the hook relies on this);
- rewritten in place for ~12+ rounds by `+0x15e8xx`/`+0x162xxx` (round-key add with a
  baked constant `abcdef1234567890…`, SBOXes, permutations);
- final round `+0x162be0` is a position-independent **reducing SBOX** (collapses to
  ~3 distinct values — the source of `M`'s low entropy).

No embedded key (proven by the oracle). **No algebraic shortcut**: disproven as a
stateless SBOX, rank/sort code, value-shift-invariant map, and multiset/permutation-
equivariant map. `enc`'s input is a 4th internal hash, *not* any of the three hooked
SHA-256 calls — the input-derivation chain is the remaining open step.

## Files

| file | role |
|---|---|
| `cp.js` + `cp_lib.py`   | **chosen-plaintext oracle**: inject any 32-byte input at `+0x15e834`, read `enc(input)` at `+0x127d28`. `Signer().enc(hex)` |
| `cpt.js` + `cpt_lib.py` | oracle **+ memory-snapshot tracer**: returns per-round buffer states (`T().trace(hex)`) |
| `stalk2.js`             | standalone Stalker memory-snapshot tracer (ground-truth buffer evolution) |
| `cpt0.json`             | traced round-by-round states for `enc(0)` (shows the round-key constant + final SBOX) |
| `fseq.json`             | per-input function-call sequences (shows control flow is data-dependent) |

## Build & run

```bash
# emulator-5554 with frida-server; app com.coupang.mobile 9.5.1 installed
frida-compile cp.js  -o cp.compiled.js
frida-compile cpt.js -o cpt.compiled.js
python3 -c "import cp_lib; S=cp_lib.Signer(); print(S.enc('00'*32).get('buf_f8'))"
```

The compiled bundles embed `frida-java-bridge` (Frida 17 removed the built-in Java
bridge). Captured raw request material (canonical/partial strings) carries device
identifiers and is **not** committed; only `enc(chosen-input)` data (hashes/encoded
bytes, no identifiers) is kept here.
