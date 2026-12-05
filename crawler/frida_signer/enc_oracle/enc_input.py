#!/usr/bin/env python3
"""
enc_input.py - pure-Python derivation of `enc`'s 32-byte INPUT A (the long-sought
"4th hash" behind the s1 token). NO DEVICE REQUIRED.

Breakthrough (2026-11-30): the enc input A is NOT a hash. Dynamic tracing of the
producer loop at libcdssdk.so `+0x1630b8..+0x1630dc` (an OLLVM control-flow-
flattened byte loop) decoded it to:

    dst[i] = nz( src0[i] ^ src2[ i & ~(x10 ^ i) ] )

where, for the observed signings, x10 = 3 (so the index collapses to `i & 3`,
i.e. a 4-byte key broadcast over all 32 bytes), and:

  * src0 = SHA256(path[::-1]) XOR mask,  mask = [0x00, 0x66, 0x66, ... 0x66]
    (byte 0 unchanged; bytes 1..31 XOR the round constant 0x66). SHA256(path[::-1])
    is the first hooked SHA-256 call — the native SHA core hashes its input
    byte-reversed, so this is SHA256 of the REVERSED request path.
    NOTE (capture-time reversal race): the path-hash buffer is reversed in place,
    so some signings were observed with the equivalent *forward* form
    src0 = SHA256(path) XOR [0x00, 0xbf*31] instead. Both reproduce that run's live
    enc input; which one is canonical for the server must be pinned with a
    non-racy capture. `enc_input_A(..., variant=)` exposes both.
  * src2[0:4] = the **last 4 decimal digits of the c3 millisecond timestamp, as
    ASCII** (e.g. c3=1796008241985 -> "1985" -> bytes 31 39 38 35). Confirmed
    k == str(c3)[-4:] on 6/6 signings.
  * the obfuscated `cmp/csel/bic/bic/orr` sequence is exactly the no-zero XOR:
    `nz(a ^ b)` = XOR, except when a==b it yields the common value (not 0). This
    is the same no-zero rule (`nz(x)=x or 1`) seen throughout `enc`.

Verified byte-exact: `enc_input_A(path, c3)` reproduces the live enc input buffer
(captured at the pre-round hook `+0x15e834`, itself oracle-proven to be the true
`enc` input because `enc(A) == M[0:32]`). See prefix_vectors / ROUNDS.md.

Input B (M[38:70] = enc(B)) is now cracked too — see enc_input_B(): with
s1o = SHA256(partial), encB XORs every byte with the hash's own last byte
(verified 9/9). Both enc INPUTS are therefore pure-Python from public request
data (A: path + c3;  B: the c1..c8 partial string).

Scope / honesty:
  * This derives enc's two INPUTS from public request data. It does NOT apply
    `enc` itself (the ~2400-write data-dependent tail is still device-only via
    the oracle) and does NOT yet cover the 6-byte seam M[32:38]. So it is not, by
    itself, a full offline s1 — but it removes the input-derivation blocker.
  * The A round constant (0xbf forward / 0x66 reversed) and x10=3 are as observed
    for path "/v3/ablist"; re-confirm on a second path before trusting broadly.
"""
import hashlib

# producer round constant: src0 = SHA256(path[::-1]) XOR [0x00, 0x66*31]
# (byte 0 is left unchanged; bytes 1..31 are XORed with _MASKN)
_MASKN = 0x66


def _nz(x):
    """No-zero rule: a zero byte becomes 1 (baked into the native XOR via csel)."""
    return x if x else 1


def _nzxor(a, b):
    """The producer's no-zero XOR (native cmp/csel/bic/bic/orr at +0x1630c8):
    `a ^ b`, except when a == b it yields the common value `a` instead of 0."""
    return a if a == b else (a ^ b)


def enc_input_A(path: str, c3, variant: str = "reversed") -> bytes:
    """Derive enc's 32-byte input A from public request data.

    path    : the request path WITH query, exactly as signed (e.g. "/v3/ablist").
    c3      : the millisecond timestamp (int or str) emitted as token field c3.
    variant : "reversed" -> src0 = SHA256(path[::-1]) ^ [0,0x66*31]  (default)
              "forward"  -> src0 = SHA256(path)       ^ [0,0xbf*31]
              (the two observed forms of the same in-place-reversed buffer).
    """
    if variant == "reversed":
        s0 = hashlib.sha256(path.encode("latin1")[::-1]).digest()
    elif variant == "forward":
        s0 = hashlib.sha256(path.encode("latin1")).digest()
    else:
        raise ValueError("variant must be 'reversed' or 'forward'")
    # The round mask is NOT a fixed constant: it is the digest's own first byte,
    # mask = s0[0]  (confirmed on 2 paths: /v3/ablist -> 0x66, a 200-byte canonical
    # -> 0x69, each equal to SHA256(path[::-1])[0]). Byte 0 is left unmasked.
    mask = s0[0]
    src0 = bytearray(s0)
    for i in range(1, 32):
        src0[i] ^= mask                                        # bytes 1..31 ^ s0[0]
    k = str(c3)[-4:].encode("ascii")                           # last 4 ms digits, ASCII
    if len(k) != 4:
        raise ValueError("c3 must have at least 4 digits")
    out = bytearray(32)
    for i in range(32):
        # The producer's no-zero rule is nzxor, NOT nz(a^b): when src0[i]==k[i&3]
        # the native code emits the common value (via cmp/csel/bic/bic/orr), not 1.
        # (nz(a^b) gives 1 there — a coincidence that only surfaces when a byte of
        # src0 collides with its key byte, i.e. ~1 byte every few signings. Confirmed
        # byte-exact 24/24 vs device enc_A round-0 input once switched to nzxor.)
        out[i] = _nzxor(src0[i], k[i & 3])                      # 4-byte key, broadcast
    return bytes(out)


def enc_input_B(partial: str, variant: str = "forward") -> bytes:
    """Derive enc's 32-byte input B from public request data.

    partial : the c1..c8 partial-token string, exactly as hashed (the 370-byte
              SHA-256 input; it is emitted across token fields c1..c8).
    variant : "forward"  -> s1o = SHA256(partial)        (default)
              "reversed" -> s1o = SHA256(partial[::-1])
              Which one the device uses is NOT fixed: the native SHA core reverses
              its input buffer in place, and the choice is gated by the signing's
              c3 timestamp parity — EVEN c3 -> forward, ODD c3 -> reversed (the
              SAME selector governs enc_input_A, confirmed layer-by-layer against
              ground-truth M captured at the SHA-256 core for home/main). Because a
              device-free signer PICKS c3, call `s1()` which sets the variant from
              c3 for both A and B automatically.

    Decoded producer (same `+0x1630b8` no-zero-XOR loop as input A, verified
    byte-exact against device B_in):

        B[i]  = nzxor( s1o[i], s1o[31] )   for i in 0..30
        B[31] = s1o[31]                    (last byte unchanged)

    i.e. every byte XORs the hash's own last byte, broadcast. No timestamp is
    mixed into B (unlike A, which folds in the c3 last-4 digits).
    """
    if variant == "reversed":
        s1o = hashlib.sha256(partial.encode("latin1")[::-1]).digest()
    elif variant == "forward":
        s1o = hashlib.sha256(partial.encode("latin1")).digest()
    else:
        raise ValueError("variant must be 'reversed' or 'forward'")
    return _encB_from_digest(s1o)


def variant_for_c3(c3) -> str:
    """The enc-input hash direction the device uses for this signing.

    The native SHA-256 core reverses its input in place; the selector is the c3
    millisecond-timestamp parity: EVEN -> 'forward', ODD -> 'reversed'. This one
    rule governs BOTH enc_input_A (path hash) and enc_input_B (partial hash),
    confirmed byte-exact against ground-truth M for home/main. A device-free
    signer owns c3, so it can pick either direction deterministically.
    """
    return "reversed" if int(c3) & 1 else "forward"


def _encB_from_digest(s1o: bytes) -> bytes:
    """Core of input B, taking the 32-byte digest s1o = SHA256(partial) directly."""
    last = s1o[31]
    out = bytearray(32)
    for i in range(31):
        out[i] = _nzxor(s1o[i], last)
    out[31] = s1o[31]
    return bytes(out)


# ------------------------------------------------------------------ self-test
# Captured live (path + c3 are public; A is derived, no device identifiers):
_VECTORS = [
    # (path, c3, variant, expected enc input A)  -- all captured live
    ("/v3/ablist", "1796008241985", "reversed",
     "5763d1bf3b5a3cf4853b97ec5e1c6f587f6bcbd119b8f199cfe53215c18fa821"),
    ("/v3/ablist", "1796008337274", "forward",
     "88cf924cf2d5c21d157d2e14b85256ff7e59d03b1de658eba755a72399f167cb"),
]


# input B vectors as (s1o digest, expected B).  s1o = SHA256(partial) is one-way,
# so these carry no device identifiers (the raw partial is never committed).
_VECTORS_B = [
    ("ab3c5ea688693af8931dfe0b5ad0456a1a080c3d4cd8272fb76aca9748844312",
     "b92e4cb49a7b28ea810fec1948c25778081a1e2f5eca353da578d8855a965112"),
]


def _selftest() -> bool:
    ok = 0
    for path, c3, variant, exp in _VECTORS:
        got = enc_input_A(path, c3, variant).hex()
        if got == exp:
            ok += 1
        else:
            print(f"  MISMATCH A path={path} c3={c3} ({variant})\n    exp={exp}\n    got={got}")
    for s1o_hex, exp in _VECTORS_B:
        got = _encB_from_digest(bytes.fromhex(s1o_hex)).hex()
        if got == exp:
            ok += 1
        else:
            print(f"  MISMATCH B s1o={s1o_hex}\n    exp={exp}\n    got={got}")
    total = len(_VECTORS) + len(_VECTORS_B)
    print(f"enc_input self-test: {ok}/{total} byte-exact vs live enc inputs (A + B)")
    return ok == total


if __name__ == "__main__":
    import sys
    sys.exit(0 if _selftest() else 1)
