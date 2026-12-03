# Coupang Android — Layered Security Model

> Condensed from a 23-stage reverse-engineering effort on `com.coupang.mobile` 9.5.1.
> Full method: static (apktool/jadx) → dynamic (mitmproxy) → native (Frida/Unicorn on `libcdssdk.so`) → device signing-oracle → controlled A/B.

## One sentence
Coupang escalated its defense from **"verify the request" (L1–L5, software-breakable)** to **"verify the hardware" (L6, not breakable in software)**. High-value data (PDP/search) is gated not by how perfect the request is, but by whether the device is a Google-attested, factory-locked phone.

## The 8 layers (outside-in)

| # | Layer | Mechanism | What it blocks | Our status |
|---|---|---|---|---|
| L1 | Edge fingerprint | **Akamai** — TLS JA3/JA4, `_abck`/`bm_sz` cookies; 403 pages cite `errors.edgesuite.net` | plain curl / non-app TLS stacks | ✅ passed via curl_cffi `chrome` impersonation |
| L2 | Geo / network | **Korea egress IP** required; `X-COUPANG-ORIGIN-REGION`/`TARGET-MARKET=KR` | non-KR IP → app shows "Network connection is not working" | ✅ passed via KR proxy |
| L3 | Request signature | **`X-Signature`** = `SHA-256(X-Timestamp + pcid.takeLast(lastDigit))`, **keyless** | *(intended)* tamper / replay | ✅ client algo reproduced offline, 17/17 — but a 2026-12-03 live A/B showed the server does **not** enforce it on the anonymous routes (garbage value, or no header at all, still 200) |
| L3 | Request signature | **`x-cp-s`** = ECDH(P-256) + AES-GCM + monotonic counter; signs a 14-segment canonical (not just path); algo version `1.1.0` | forged requests | ✅ reproduced via native/device oracle |
| L4 | Session | **`sid`** from `/v3/intro` → `cartSessionId` binds content requests | no session / stale `sid` → 403 or empty shell | ✅ refresh |
| L5 | Gateway admission | **`method + path-template` × device-trust** matrix; 200 and 403 coexist on the same IP by route | high-value routes (PDP / PLP entry / search / category home) | ⚠️ the gate lives here |
| **L6** | **Device integrity** | **Play Integrity `STRONG`** (Google-signed verdict) + **hardware Key Attestation / RKP** (TEE reports true `verifiedBootState`/`deviceLocked`) | emulators (reach only `DEVICE`), rooted/unlocked ROMs (TEE exposes them) | 🔴 **the core wall — no stable software bypass** |
| L7 | Fraud / env | **Incognia** 3rd-party risk score; app self-reads `ro.kernel.qemu=1`, `ro.hardware=ranchu`, `/dev/goldfish*` | high-risk / emulator device profiles | 🟡 hookable but not the primary gate (cutting Incognia alone still 403s PDP) |
| L8 | Behavior / account | rate limits, telemetry (`mercury.coupang.com`), login state | abnormal frequency, anomalous access | ◻️ not a reverse-engineering problem |

## Three takeaways
1. **The gate is a 2-D matrix (route × device-trust), not a single switch.** Same device, same IP, same signature: low-value routes (home feed / brand-shop / telemetry) → 200; high-value routes → 403.
2. **L1–L5 are algorithm/protocol problems — all solved.** Fingerprint, both signatures, and session were reproduced in software.
3. **L6 is a physics problem — the real wall.** A Google private key signs the verdict (hooking can't forge the signature), the server verifies it (local forgery fails), and the TEE reports boot state truthfully (a modified device is always exposed).

## Why we don't "bypass" L6
Keybox injection (`TrickyStore` + leaked keybox) or TEE attestation-key extraction can reach `DEVICE` level, but **`STRONG` depends on Google's backend hardware evaluation and collapses the instant the keybox is revoked** — unreliable for a target that requires `STRONG`. The sustainable path is to *satisfy* L6 with genuine locked hardware and move instrumentation to a layer that doesn't break it (see `ANALYSIS-AND-DESIGN.md` §2.1). Notably, **there is no certificate pinning**, so a clean device + side-channel mitmproxy fully reveals PDP traffic once L6 is met.

## Key correction (intellectual honesty)
An early hypothesis treated `x-cp-s`'s `c7` as the hardware-attestation carrier. Decoding it showed a **bare 91-byte P-256 public key (SPKI) with no certificate chain and no attestation extension**, identical across all routes — so the server cannot verify hardware from it. Hardware proof travels **out-of-band** (Play Integrity + RKP + `setAttestationChallenge`). Likewise, the "IP reputation gates PDP" hypothesis was **falsified**: a real Korean mobile IP (SKT/LG U+) with a fresh `sid` still 403s PDP. Finally, **L3 `X-Signature` is not a server-enforced gate on the anonymous routes**: a controlled A/B (correct vs. garbage vs. absent signature, on `/v3/intro` and brand-shop) returned 200 either way — the header is reproduced faithfully client-side but gates nothing there; the real gates are L1/L2 (and, for `home/main`, `x-cp-s`).
