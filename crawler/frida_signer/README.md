# frida_signer — host-side x-cp-s via in-process native call

Two Frida tools, both built on the key enabler: **frida 17 dropped the built-in Java
bridge, so the agents are built with `frida-compile` bundling `frida-java-bridge`**
(prebuilt `*.compiled.js` are checked in — no npm needed to run).

## 1. frida_sign.py + agent.js  — the signer (replaces the am-broadcast/logcat oracle)
Calls the app's real `SignatureGeneratorImpl.signData(path, …)` in-process and returns
a valid `x-cp-s` (code 0) for any path. Each token re-validates through the pure-Python
layer (`../xcps.py`).
```
python3 frida_sign.py /v3/intro
```

## 2. capture_dss.js  — the analysis harness (how s1 was pinned down)
Hooks the exact Java→native boundary `DeviceSecuritySdk.s(headers, partialToken, ts,
…) -> "code|x-cp-s"`. The native side adds c9/s3/s1. Capturing (input→output) pairs is
what let us prove s1 is a keyed, nonced SHA-256 construction (see ../../docs/SIGNING.md
§2d). Build: `frida-compile capture_dss.js -o capture_dss.compiled.js`.

> Captured `headers` contain live device identifiers (FCM token, device UUIDs) — the
> raw pairs are sensitive and intentionally NOT committed.

## Requirements
An emulator/device with the app installed + frida-server running, host `frida` + (to
rebuild agents) `frida-compile` with `frida-java-bridge`. Set `CP_SERIAL` if not the
default emulator.
