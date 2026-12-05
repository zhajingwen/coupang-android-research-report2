---
name: oracle-divergence-debug
description: >-
  Diagnose why an emulation-based oracle (Unicorn/QEMU/Frida-driven re-implementation of a
  native routine — a signer, cipher, hash-assembly, serializer) disagrees with the real
  device/binary on SOME inputs while matching on most. Use this WHENEVER a reverse-engineered
  oracle is "mostly right": an off-by-one-byte, a ~5–30% failure rate, a residual that resists
  fixing, a "finalize/tail" that won't close, or a divergence someone already blamed on a
  root cause that the fix never resolved. Reach for it before planning any large refactor to
  "add missing state" or "share memory" — those premises are often wrong, and this skill's
  measurement-vs-computation discipline usually finds a cheap real cause first. Triggers on:
  oracle vs device mismatch, Unicorn/Frida snapshot divergence, "enc/sign/hash reproduces
  but one byte differs", stale ground-truth fixtures, OLLVM-flattened transform debugging.
---

# Debugging emulation-oracle divergence

You have an oracle: an emulated or re-implemented version of a native routine, meant to
reproduce the real device/binary byte-for-byte without running it. It matches on most inputs
but diverges on some. Your job is to find out *why* and close the gap.

The failure mode this skill exists to prevent is **burning hours fixing the computation when
the bug is in the measurement.** A "mostly-right with a stubborn residual" oracle is the
signature of an *observation* bug — reading the right memory at the wrong instant, reading
the wrong memory, or comparing against a reference that was itself captured wrong — far more
often than a genuine gap in the modeled algorithm. Treat the measurement as a suspect, not a
given.

## The one principle

Separate two questions and never conflate them:

1. **Is the computation faithful?** Does the emulator execute the same instructions over the
   same inputs and intermediate state as the device?
2. **Is your observation of it faithful?** Are you capturing the output at the right moment,
   from the right address, and comparing it to a reference that is actually ground truth?

A divergence lives in exactly one of these. People default to assuming (1) because it's the
interesting answer, so a confident-sounding root cause almost always points there. Check (2)
first — it is cheaper to test and more often the culprit.

## Diagnostic ladder

Work these in order. Each rung either localizes the bug or promotes you to the next.

1. **Isolate the failing set, deterministically.** Pin down exactly which inputs fail and
   reproduce them offline with no device in the loop. Debug on the 4 failing vectors, never
   on all 20. A flaky or input-dependent failure rate ("~21%") is itself a clue — it usually
   means a condition that is *sometimes* exercised, e.g. a store that only sometimes changes
   the byte you snapshot.

2. **Bisect in trace space: find the last point where oracle == device, and the first point
   where they differ.** Instrument both sides to dump the working buffer / registers at
   candidate PCs. The gap you're hunting lives between those two points. In practice you are
   looking for the moment the two recordings part ways.

3. **Apply the pivotal inference.** If, at some instruction, the **input bytes are identical
   AND the code is identical** but the **output differs**, then the divergence cannot be in
   the pure transform of those bytes. It must be one of:
   - (a) the transform reads **state outside the bytes you controlled** (a neighbor buffer, a
     stack slot, a const table that your emulator didn't seed), **or**
   - (b) a **capture/extraction artifact** — you are reading the output at the wrong instant
     or the wrong place, or the "device truth" you compare to was mis-captured.
   Enumerate both. **Test (b) first; it's almost free.** (b) failing to explain it is what
   licenses the expensive (a) investigation — not the other way around.

4. **Interrogate the measurement harness itself.** For a memory-captured output, the decisive
   question is *when* your capture fires relative to the write that produces the final byte.
   See the pitfalls below — the pre-commit write-hook trap closes a startling fraction of
   these cases. Re-read your own capture code with the assumption that it is wrong.

5. **Validate against self-verifying ground truth, not a secondary snapshot.** Your fixtures
   may carry the *same* capture bug as your oracle. Anchor on something that proves itself:
   a value `V` where `H(V) == known_output` for a known hash `H`, a checksum that must match,
   a round-trip that must invert. If `SHA256(M) == s1` and you captured `s1` cleanly, then the
   *real* `M` is whatever hashes to it — trust that over a separately-snapshotted `M`.

## Known pitfalls (check these explicitly)

- **Emulator write-hooks fire BEFORE the store commits.** In Unicorn, a `UC_HOOK_MEM_WRITE`
  handler runs *before* the byte lands in memory, so `uc.mem_read(addr, n)` inside it returns
  the buffer *without* the current write. Snapshotting a "final" buffer there silently drops
  the last store's byte. This masquerades perfectly as an "off-by-one-byte, only sometimes":
  it only shows when that last store actually *changes* the byte (otherwise it's a coincidental
  no-op). **Fix:** read the committed buffer at a later stable PC (e.g. where the device stops
  tracing it), or fold the hook's `value` argument in at `addr` yourself. QEMU/other engines
  have analogous pre/post-write ordering — know which your hook is.

- **A register snapshot at a flattened block's entry is not what a later phase uses.** Under
  OLLVM / control-flow flattening, a routine reloads its working registers from the stack
  inside the dispatch loop. The `x19`/`x22`/etc. you read at the entry PC of a "finalize"
  block are stale intermediates, not the pointers phase-2 dereferences. Don't reason about a
  later phase's base registers from an earlier snapshot — trace the actual load at the actual
  PC that uses it.

- **Your ground-truth fixtures may be capture artifacts.** If the same buggy hook captured
  your stored reference outputs, they'll "confirm" the buggy oracle and contradict the fixed
  one. When a fixed oracle starts *failing* a stored vector it used to pass, suspect the
  vector before reverting the fix — re-derive it from a self-verifying anchor (rung 5).

- **Frida `NativePointer.toString()` returns hex strings.** Parse with `int(x, 0)`, not
  `int(x)`. Register files dumped over RPC are strings; re-hydrate before arithmetic.

## Behavioral discipline (this is where hours are saved or lost)

- **Do not trust an inherited "root cause —定论/confirmed".** A prior session (or your own
  earlier self) may hand you a confident diagnosis. Re-derive it from evidence before building
  on it. The headline example behind this skill had a fully-written-up root cause ("separate
  snapshots lose the device's adjacent buffer layout; needs a shared-memory refactor") that
  was simply wrong; the real cause was one line in the extraction.

- **When evidence you already have contradicts the planned fix, STOP and resolve the
  contradiction first.** In that same case, an earlier experiment ("force the neighbor bytes
  to the correct value throughout → 0/4 fixed") already *disproved* the shared-memory premise,
  because the proposed fix just arranges those same neighbor bytes. A fix whose mechanism a
  prior result contradicts will not work. This contradiction is the most valuable signal you
  have — don't walk past it toward the refactor.

- **Prefer a short discriminating experiment over a long speculative refactor.** A 10-minute
  instrumented run that distinguishes hypothesis (a) from (b) is worth more than a multi-hour
  rewrite whose success is unproven. Spend thinking on *which cheap measurement splits the
  hypotheses*, then run it. Only escalate to architectural changes once the cheap probes have
  actually ruled out the measurement.

## Worked example

`references/coupang-enc-b.md` walks the full case this skill is distilled from: an `enc_B`
signing-oracle residual that sat at "~79% end-to-end, ~21% off-by-one-byte" and was wrongly
attributed to buffer-adjacency loss, then closed to 16/16 by fixing a single pre-commit
write-hook read. Read it when you want the concrete shape of each rung — the instrumentation
scripts, the trace output, and how the self-verifying `SHA256(M)==s1` anchor settled it.
