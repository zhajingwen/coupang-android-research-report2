# Worked example: the Coupang `enc_B` off-by-one-byte residual

This is the case `oracle-divergence-debug` is distilled from. It is a textbook instance of a
*measurement* bug wearing the costume of a *computation* gap. Read it alongside the ladder in
SKILL.md; the rung numbers below match.

## Setup

- Target: `com.coupang.mobile` native `libcdssdk.so` (arm64, OLLVM control-flow-flattened).
- Goal: reproduce the `x-cp-s` `s1` token fully offline. `s1 = SHA256(M)`, where the 70-byte
  `M = enc(A)[32] ‖ seam[6] ‖ enc(B)[32]`.
- Oracle: a pure-Unicorn `EncOracle` (`crawler/frida_signer/enc_oracle/enc_full.py`) that
  seeds a captured enc-entry snapshot and runs the flattened `enc` dispatcher, extracting the
  32-byte output. Two variants: A and B.
- Symptom: end-to-end `SHA256(M)==s1` sat at ~79%. `enc_A` was byte-exact; `enc_B` diverged on
  ~15–25% of signings, always by **exactly one byte** in the tail. A prior write-up had
  "定论" (confirmed) the cause as: the device places `enc_A`'s output buffer adjacent to
  `enc_B`'s (`x0_A = x0_B + 0x20`), `enc_B`'s finalize reads that neighbor via a stack pointer
  array, and because the oracle ran A and B as *separate* snapshots the neighbor reads hit
  stale memory. Proposed fix: merge A and B into one shared-memory emulation (a multi-hour
  refactor of `enc_full.py`).

## The contradiction that should have stopped the refactor (discipline)

The prior investigation had already run this experiment: *force the neighbor region
`buflo[0x20:0x40]` to the correct `enc_A` output throughout the whole enc_B run* → **0/4
failing vectors fixed.** But arranging the real adjacent layout (the proposed refactor) does
exactly that — puts the real `enc_A` output at `buflo+0x20`. If forcing those bytes changes
nothing, the shared-memory layout changes nothing. The planned fix's mechanism was already
disproven by a result in hand. That contradiction was the signal to re-open the diagnosis, not
to start the refactor.

## Rung 1 — isolate failing set, offline

`cmp_prerev.py` replays 20 captured vectors through the oracle with no device, auto-selecting
the failing ones. Result: `prerev 20/20, final 16/20`. Four failures, each a single tail byte:

```
c3=…600 idx 27: dev 0x74 / orc 0x70
c3=…675 idx 23: dev 0x79 / orc 0x06
c3=…914 idx 28: dev 0x72 / orc 0x06
c3=…743 idx 27: dev 0x7b / orc 0x06
```

Note the "~21%" is 4/20 and the oracle mostly produces `0x06` (a filler value) where the
device has a live byte — a hint that one *store* is being missed, not that the math is wrong.

## Rung 2–3 — bisect, then the pivotal inference

The oracle captured the buffer at the finalize entry PC (`+0x161930`) and compared to the
device's captured buffer there: **identical, 20/20** (`prerev` match). So at the entry to the
last transform, oracle input == device input, byte-for-byte. Yet the final output differed.

Input identical + code identical + output different ⇒ by rung 3, the cause is either (a) the
finalize reads state outside `buffer[0:32]`, or (b) an extraction artifact. The prior work had
chased (a) exhaustively (injecting neighbors, registers, stack — all 0/4). That exhaustion is
precisely what should have promoted (b) to prime suspect.

## Rung 4 — interrogate the harness

A trace that instead read the committed buffer at `CALLOFF` (`+0x127d28`, where the device
stops tracing the buffer) — rather than inside the write hook — produced the **correct** output
for the failing vector. Diffing the two capture methods exposed the bug:

```python
# WRONG — fires before the store commits, drops the final store's byte:
def hw(uc, ac, ad, sz, v, u):
    if buflo <= ad < buflo+32 and ENC_WIN[0] <= uc.reg_read(UC_ARM64_REG_PC) < ENC_WIN[1]:
        last[0] = bytes(uc.mem_read(buflo, 32))   # <-- current write NOT yet applied

# RIGHT — read the committed buffer at a stable later PC:
def hc(uc, a, s, u):
    if a == CALLOFF:
        out[0] = bytes(uc.mem_read(buflo, 32)); uc.emu_stop()
```

Unicorn's `UC_HOOK_MEM_WRITE` runs *before* the byte lands. The finalize is a comparison-driven
permutation (`ldrsb`+`cmp`+`csel`); its last store sometimes rewrites a tail byte and sometimes
is a no-op. Reading in the hook captured the pre-store buffer, so the result was wrong *only*
when that last store actually changed its byte — exactly the "random ~21% off-by-one."

## Rung 5 — validate against self-verifying ground truth

Fixing the extraction to read at `CALLOFF` gave 20/20 on the replay set. But the oracle's own
`snapenc_B.json` self-test then showed 3/5 — two stored `encout` vectors now "failed". Those
stored values had been captured with the *same* pre-commit method (`idx30 0x06→0x08`,
`idx27 0x06→0x62`): they were stale artifacts, not truth. The authoritative anchor was `M`
itself, because `SHA256(M)==s1` is self-proving and `s1` was captured cleanly at the SHA core.
Against `M`: `encA 16/16, encB 16/16, M 16/16, SHA256(M)==s1 16/16`. The two stale fixture
bytes were corrected; end-to-end closed to 100%.

## Fixes landed

- `enc_full.py`: variant-B reads the committed buffer at `CALLOFF` instead of inside the
  write hook (one-line class of fix). Variant-A unchanged, no regression.
- `snapenc_B.json`: two stale `encout` bytes corrected to the committed values.
- `verify_s1_e2e.py`: a committed device-free regression — oracle builds `enc_A`/`enc_B`,
  assembles `M`, hashes, and checks all four against the fixture (16/16).

## The red herring, named

The "adjacent buffer layout / shared-memory refactor" root cause was confident, detailed, and
wrong. The finalize *is* OLLVM-flattened and *does* read via stack pointers — all true — but
none of it mattered, because the transform's input already matched the device; only the moment
of extraction was off. Every hour spent modeling the neighbor layout was spent on question (1)
when the bug was in question (2).
