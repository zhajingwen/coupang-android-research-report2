#!/usr/bin/env python3
"""Batch capture: inject N random enc-inputs on the emulator, collect full write-traces
(cptc Stalker), save for offline per-pass analysis. Local-only (no network to Coupang)."""
import frida, subprocess, time, json, os, sys, secrets

SERIAL = "emulator-5554"; PKG = "com.coupang.mobile"
HERE = os.path.dirname(os.path.abspath(__file__))
JS = os.path.join("/private/tmp/claude-501/-Users-test-Downloads-coupang-research/"
                  "4f045b6a-1bb3-48eb-8756-98604bf42c4e/scratchpad/fridaproj", "cptc.compiled.js")
OUT = os.path.join(HERE, "firing_caps.json")
N = int(sys.argv[1]) if len(sys.argv) > 1 else 60

def spawn():
    subprocess.run(["adb", "-s", SERIAL, "shell", "am", "force-stop", PKG])
    time.sleep(1)
    dev = frida.get_device(SERIAL)
    pid = dev.spawn([PKG]); s = dev.attach(pid)
    sc = s.create_script(open(JS).read()); sc.on("message", lambda m, d: None)
    sc.load(); dev.resume(pid); time.sleep(9)
    c1 = sc.exports_sync.sign("/v3/ablist", "0", None)
    addr = c1.get("buf_f8_addr")
    return dev, pid, sc, addr

def main():
    dev, pid, sc, addr = spawn()
    print("buf_f8_addr:", addr, flush=True)
    caps = []
    i = 0
    fails = 0
    while i < N:
        inj = secrets.token_hex(32)  # 32 random bytes
        try:
            c = sc.exports_sync.sign("/v3/ablist", addr, inj)
            wst = c.get("wst")
            if not wst:
                fails += 1
                if fails > 5:
                    dev, pid, sc, addr = spawn(); fails = 0
                continue
            caps.append({"in": c.get("input_used") or inj, "wst": wst})
            i += 1
            if i % 10 == 0:
                print(f"  captured {i}/{N}", flush=True)
                json.dump(caps, open(OUT, "w"))
        except Exception as e:
            fails += 1
            print("  err:", str(e)[:60], flush=True)
            dev, pid, sc, addr = spawn(); fails = 0
    json.dump(caps, open(OUT, "w"))
    print(f"[+] saved {len(caps)} captures -> {OUT}", flush=True)

if __name__ == "__main__":
    main()
