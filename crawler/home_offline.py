#!/usr/bin/env python3
"""
home/main collector — **100% host-side signing**, no adb, no Frida, no app.

    python3 home_offline.py --pages 10

What it reproduces, end to end, in Python:

    X-Signature = SHA256( X-Timestamp + PCID[-N:] )        N = int(PCID[-1])
                  (keyless; PCID = field 12 of the `coupang-app` descriptor)
    x-cp-s      = base64( c1..c9 & s1..s6 )
        c1..c8  = partial token (c3 = epoch ms, c8 = base32(c3), c4/c7 = provisioned)
        s1      = SHA256( enc(A) ‖ seam ‖ enc(B) )          # xcps + s1_assemble
        enc     = libcdssdk.so in-place transform           # Unicorn oracle, device-free
        s3      = LE(CRC32(path+query)) ‖ nonce
        s6      = provisioned EC point

Inputs it needs once (nothing per request):
  * `CP_SO_PATH`          libcdssdk.so from the APK (arm64-v8a split)
  * `CP_TOKEN_FILE`       any previously issued x-cp-s (for c4/c7/s6), default fixture
  * a `coupang-app` descriptor (FCM/UUIDs/PCID) — `crawler/.cache/device_descriptor.json`
    or `--descriptor FILE`. Seed it once with
    `python3 frida_signer/sign_client.py --captured`; after that this script never
    touches a device again.

Output: `data/home_feed.jsonl` (9-field schema + feed extras), raw pages in `data/raw/`.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Any, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

ROOT = os.path.abspath(os.path.join(HERE, ".."))
CACHE = os.path.join(HERE, ".cache", "device_descriptor.json")
DEFAULT_OUT = os.path.join(ROOT, "data", "home_feed.jsonl")
DEFAULT_RAW = os.path.join(ROOT, "data", "raw")
HOST = "https://cmapi.coupang.com"
HOME_PATH = "/modular/v1/pages/32/home/main"

# header order matters for nothing here, but keeping the app's order keeps diffs sane
_HEADER_KEYS = [
    "baggage", "coupang-app", "run-mode", "User-Agent", "X-CMG-DCO",
    "X-COUPANG-ACCEPT-LANGUAGE", "X-COUPANG-APP-NAME", "X-COUPANG-APP-REQUEST",
    "X-COUPANG-FONT-SCALE", "X-COUPANG-ORIGIN-REGION", "X-COUPANG-TARGET-MARKET",
    "X-CP-APP-ID", "x-cp-app-req-time", "X-Signature", "X-Timestamp", "x-view-name",
]
USER_AGENT = ("Dalvik/2.1.0 (Linux; U; Android 14; sdk_gphone64_arm64 "
              "Build/UE1A.230829.036)")


# --------------------------------------------------------------------------- #
# one-time inputs
# --------------------------------------------------------------------------- #
SO_CANDIDATES = [
    os.path.join(HERE, "lib", "libcdssdk.so"),
    os.path.join(ROOT, "fixtures", "libcdssdk.so"),
    os.path.join(HERE, ".cache", "libcdssdk.so"),
]


def find_so(explicit: Optional[str] = None) -> str:
    """Resolve libcdssdk.so: --so > $CP_SO_PATH > crawler/lib > fixtures > .cache."""
    for cand in (explicit, os.environ.get("CP_SO_PATH"), *SO_CANDIDATES):
        if cand and os.path.exists(cand):
            return cand
    raise SystemExit(
        "libcdssdk.so not found. It is the ARM64 native SDK inside the app's split:\n"
        "  adb shell pm path com.coupang.mobile          # take split_config.arm64_v8a.apk\n"
        "  adb pull <that split> /tmp/split.apk\n"
        "  unzip -j /tmp/split.apk 'lib/arm64-v8a/libcdssdk.so' -d crawler/lib/\n"
        "then re-run (or pass --so / CP_SO_PATH).\n"
        "looked at: " + ", ".join(str(c) for c in SO_CANDIDATES))


def load_descriptor(path: Optional[str] = None) -> str:
    """The `coupang-app` header (FCM token / UUIDs / PCID / cart sid)."""
    for p in (path, os.environ.get("CP_APP_HEADER_FILE"), CACHE):
        if not p or not os.path.exists(p):
            continue
        raw = open(p, encoding="utf-8").read().strip()
        if raw.startswith("{"):
            raw = json.loads(raw).get("coupang_app", "")
        if raw.startswith("COUPANG|") and len(raw.split("|")) >= 13:
            return raw
    env = os.environ.get("CP_APP_HEADER", "")
    if env.startswith("COUPANG|") and "<pcid>" not in env:
        return env
    raise SystemExit(
        "no `coupang-app` descriptor.\n"
        "  seed it once:  python3 frida_signer/sign_client.py --captured\n"
        f"  (writes {CACHE})\n"
        "  or pass --descriptor FILE / set CP_APP_HEADER.")


def pcid_from_descriptor(desc: str) -> str:
    """Field 12 of the 9.5.1 descriptor is the numeric PCID (9 is the dash-less uuid)."""
    f = desc.split("|")
    if len(f) > 12 and f[12].strip():
        return f[12]
    return f[9] if len(f) > 9 else "0"


# --------------------------------------------------------------------------- #
# offline signer
# --------------------------------------------------------------------------- #
class OfflineSigner:
    """X-Signature (pure function) + x-cp-s (XcpsBuilder over the Unicorn `enc` oracle)."""

    def __init__(self, so_path: str, token_file: str, descriptor: str,
                 snap_a: Optional[str] = None, snap_b: Optional[str] = None):
        # guard: this class must never reach for a device
        # sys.modules["frida"] is None when a test deliberately blocks the import
        if sys.modules.get("frida") is not None:
            raise RuntimeError("frida is loaded — this signer must stay device-free")

        from xcps import DeviceCredential, XcpsBuilder
        import signer as signer_mod

        self.desc = descriptor
        self.pcid = pcid_from_descriptor(descriptor)
        self.x_signature = signer_mod.sign_x_signature

        enc_dir = os.path.join(HERE, "frida_signer", "enc_oracle")
        if enc_dir not in sys.path:
            sys.path.insert(0, enc_dir)
        from enc_full import EncOracle
        from s1_assemble import assemble_s1

        snap_a = snap_a or os.environ.get("CP_SNAP", os.path.join(enc_dir, "snapenc.json"))
        snap_b = snap_b or os.environ.get("CP_SNAP_B", os.path.join(enc_dir, "snapenc_B.json"))
        t0 = time.time()
        self.oracle_a = EncOracle(so_path, snap_a, variant="A")
        self.oracle_b = EncOracle(so_path, snap_b, variant="B")
        self.boot_s = time.time() - t0

        cred = DeviceCredential.from_token(self._issued_token(token_file))
        self.builder = XcpsBuilder(
            cred,
            s1_builder=lambda path, c3, partial: assemble_s1(
                path, c3, partial, self.oracle_a.enc, self.oracle_b.enc),
        )

    @staticmethod
    def _issued_token(path: str) -> str:
        """First line of the token fixture (a live-issued token: c4/c7/s6)."""
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" not in line[:8]:
                    return line
        raise SystemExit(f"no token found in {path}")

    def headers(self, method: str, path_with_query: str, view: str = "/home") -> dict:
        ts = str(int(time.time() * 1000))
        h = {
            "baggage": "enable-upstream-tti-info=true",
            "coupang-app": self.desc,
            "run-mode": "production",
            "User-Agent": USER_AGENT,
            "X-CMG-DCO": "1795747096000|392|1.0",
            "X-COUPANG-ACCEPT-LANGUAGE": "ko-KR",
            "X-COUPANG-APP-NAME": "coupang",
            "X-COUPANG-APP-REQUEST": "true",
            "X-COUPANG-FONT-SCALE": "1.0",
            "X-COUPANG-ORIGIN-REGION": "KR",
            "X-COUPANG-TARGET-MARKET": "KR",
            "X-CP-APP-ID": "com.coupang.mobile",
            "x-cp-app-req-time": ts,
            "X-Signature": self.x_signature(ts, self.pcid),
            "X-Timestamp": ts,
            "x-view-name": view,
        }
        h["x-cp-s"] = self.builder.build(method, "cmapi.coupang.com",
                                         path_with_query, h, ts=int(ts))
        return {k: h[k] for k in _HEADER_KEYS if k in h} | {"x-cp-s": h["x-cp-s"]}


# --------------------------------------------------------------------------- #
# transport
# --------------------------------------------------------------------------- #
def http_get(path_with_query: str, headers: dict, timeout: float = 40.0,
             proxies: Optional[dict] = None):
    from curl_cffi import requests as creq
    return creq.get(HOST + path_with_query, headers=headers, proxies=proxies,
                    impersonate="chrome", timeout=timeout)


def build_path(path: str, params: dict) -> str:
    import urllib.parse
    q = urllib.parse.urlencode({k: v for k, v in params.items() if v not in (None, "")})
    return path + ("?" + q if q else "")


# --------------------------------------------------------------------------- #
# diagnosis: is a 403 *our* request, or the gateway shedding load?
# --------------------------------------------------------------------------- #
_BASELINE = ("/v3/intro",
             "/modular/v1/pages/11/products/brand-shop?brandName=%EB%82%98%EC%9D%B4%ED%82%A4")


def diagnose(signer: "OfflineSigner", verbose: bool = True) -> str:
    """Probe two always-open routes to classify a feed-route 403.

    The app itself shows `일시적으로 사용자가 증가하여 서비스 접속이 원활하지 않습니다`
    ("temporary surge in users") when the gateway sheds load on the feed routes — the
    same `403 RET9999` our client gets, on the same device and IP. So: if the baseline
    routes answer 200 while `home/main` 403s, the block is server-side and retrying
    hard only deepens it.
    """
    codes = {}
    for q in _BASELINE:
        try:
            r = http_get(q, signer.headers("GET", q, view="/home"))
            codes[q.split("?")[0]] = r.status_code
        except Exception as e:  # noqa: BLE001
            codes[q.split("?")[0]] = f"err:{type(e).__name__}"
    base_ok = all(v == 200 for v in codes.values())
    if verbose:
        detail = ", ".join(f"{k}={v}" for k, v in codes.items())
        if base_ok:
            print(f"[diagnose] baseline OK ({detail}) -> the gateway is shedding load on "
                  f"the feed routes (the app shows the same '일시적으로…' screen). "
                  f"Wait a few minutes; retrying hard makes it worse.")
        else:
            print(f"[diagnose] baseline failing too ({detail}) -> IP/edge block: "
                  f"rotate egress (--proxy) or change network.")
    return "load-shed" if base_ok else "ip-block"


# --------------------------------------------------------------------------- #
# collection
# --------------------------------------------------------------------------- #
def collect(signer: OfflineSigner, pages: int, raw_dir: Optional[str],
            out_path: str, verbose: bool = True, pool=None,
            delay: float = 3.0, retries: int = 4, backoff: float = 8.0,
            keep_trying: bool = False) -> list[dict]:
    """`pool` (proxies.ProxyPool) rotates the KR egress IP — needed when the gateway
    starts returning 403 `RET9999` for a warmed-up IP (it does, at ~150 requests)."""
    from coupang_crawler import parse_home, write_jsonl, print_products_report

    # 1) guest session (signed, identical machinery)
    sid = ""
    intro = build_path("/v3/intro", {})
    r = http_get(intro, signer.headers("GET", intro, view="/intro"),
                 proxies=pool.as_dict(pool.next()) if pool else None)
    if r.status_code == 200:
        from cmapi import find_sid
        sid = find_sid(r.json()) or ""
    if verbose:
        print(f"[sid] {'guest session ' + sid[:8] + '...' if sid else 'bootstrap failed'}")

    rows: list[dict] = []
    seen: set = set()
    next_key = ""
    last_view_types = "U_WIDGET,NONE,QUICK_GRID_CATEGORY,LIST_BANNER"
    stats = {"ok": 0, "denied": 0, "other": 0}

    for page in range(1, pages + 1):
        # The gateway now rejects the bare `?apiCall=true` shape with 403 RET9999;
        # it wants the app's paged request: curPage + cartSessionId + apiCall +
        # lastViewTypes (the previous page's entity viewTypes, comma joined).
        params = {"curPage": page, "apiCall": "true",
                  "lastViewTypes": last_view_types}
        if sid:
            params["cartSessionId"] = sid
        if next_key:
            params["nextPageKey"] = next_key
        pq = build_path(HOME_PATH, params)
        hdrs = signer.headers("GET", pq)

        # The gateway rate-limits this route (403 RET9999 that clears after a pause),
        # so pace the pages and retry a denied page with fresh ts/sid/proxy.
        attempt = 0
        while True:
            attempt += 1
            pq = build_path(HOME_PATH, params)
            hdrs = signer.headers("GET", pq)
            proxy = pool.next() if pool else None
            t0 = time.time()
            r = http_get(pq, hdrs, proxies=pool.as_dict(proxy) if proxy else None)
            dt = (time.time() - t0) * 1000
            if r.status_code == 200 or attempt > retries:
                break
            if attempt == 1:
                verdict = diagnose(signer, verbose)
                if verdict == "load-shed" and not keep_trying:
                    if verbose:
                        print("[403] stop: server-side load-shedding, not a signing/param "
                              "problem. Re-run later (or pass --keep-retrying).")
                    return rows
            if verbose:
                print(f"[403] page {page} attempt {attempt} denied — backing off "
                      f"{backoff * attempt:.1f}s")
            time.sleep(backoff * attempt)
        tok = hdrs["x-cp-s"]
        if verbose:
            print(f"[req] page {page}: x-cp-s {len(tok)}B  {dt:.0f} ms  -> {r.status_code}")

        if r.status_code != 200:
            stats["denied" if r.status_code == 403 else "other"] += 1
            if verbose:
                print(f"       body: {r.text[:120]}")
            break

        payload = r.json()
        if payload.get("rCode") not in (None, "", "0", "RET0000"):
            stats["denied"] += 1
            if verbose:
                print(f"       rCode: {payload.get('rCode')}")
            break
        stats["ok"] += 1

        if raw_dir:
            os.makedirs(raw_dir, exist_ok=True)
            name = f"home_offline_p{page}"
            with open(os.path.join(raw_dir, f"{name}.json"), "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False)

        vt = []
        for ent in (payload.get("rData") or {}).get("entityList") or []:
            v = (ent.get("entity") or {}).get("viewType") or ent.get("viewType")
            if isinstance(v, str) and v not in vt:
                vt.append(v)
        if vt:
            last_view_types = ",".join(vt)

        page_rows, next_key, census = parse_home(payload, None, None)
        fresh = []
        for row in page_rows:
            pid = row.get("productId")
            if pid and pid in seen:
                continue
            if pid:
                seen.add(pid)
            fresh.append(row)
        rows.extend(fresh)
        if verbose:
            top = ", ".join(f"{k}:{v}" for k, v in
                            sorted(census.items(), key=lambda kv: -kv[1])[:4])
            print(f"[page {page}] {len(fresh)} new products  entities[{top}]  "
                  f"nextPageKey={str(next_key)[:18]!r}")
        if not next_key:
            break
        if delay:
            time.sleep(delay)

    if verbose:
        print(f"[stats] ok={stats['ok']} denied={stats['denied']} other={stats['other']} "
              f"products={len(rows)}")
    if rows:
        write_jsonl(rows, out_path)
        print_products_report(rows, out_path)
    return rows


# A real on-wire capture from the app (2026-12-03): X-Timestamp and the X-Signature it
# sent. Neither value is identifying — it is a SHA-256 over the timestamp + PCID suffix.
_ONWIRE_VECTOR = ("1796274784644",
                  "ac69f3ffe8dfe29cacc0e32e7425b7364375b5eed10dd530e05d4dc616a2a023")


def verify(signer: "OfflineSigner") -> bool:
    """Prove the reproduced algorithm against ground truth we already have."""
    from xcps import decode_token, canonical_string

    ok = True
    ts, expected = _ONWIRE_VECTOR
    got = signer.x_signature(ts, signer.pcid)
    print(f"[verify] X-Signature(ts={ts}, PCID={signer.pcid}) -> {got[:16]}…  "
          f"{'MATCH' if got == expected else 'MISMATCH'} vs on-wire capture")
    ok &= got == expected

    path = HOME_PATH + "?apiCall=true"
    hdrs = signer.headers("GET", path)
    tok = hdrs["x-cp-s"]
    f = decode_token(tok)
    print(f"[verify] x-cp-s {len(tok)}B: c1={f['c1']} c2={f['c2']} c5={f['c5']} "
          f"c6={f['c6']} c9={f['c9']} s2={f['s2']}")
    print(f"         c3={f['c3']}  c8={f['c8']} (base32 ts)  "
          f"s1={f['s1'][:14]}…  s3={f['s3'][:10]}…")
    checks = {
        "canonical has path+query": path in canonical_string(
            "GET", "cmapi.coupang.com", path, hdrs),
        "c8 == base32(c3)": f["c8"] == __import__("xcps").base32_timestamp(int(f["c3"])),
        "s2 == 1.1.0": f["s2"] == "1.1.0",
        "device-free": sys.modules.get("frida") is None,
    }
    for k, v in checks.items():
        print(f"         {k:26s} {'OK' if v else 'FAIL'}")
        ok &= bool(v)
    print(f"[verify] {'PASS' if ok else 'FAIL'}")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="home/main collector, host-side signing only")
    ap.add_argument("--pages", type=int, default=10)
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--raw-dir", default=DEFAULT_RAW)
    ap.add_argument("--no-raw", action="store_true")
    ap.add_argument("--delay", type=float, default=3.0,
                    help="seconds between pages (the route rate-limits)")
    ap.add_argument("--keep-retrying", action="store_true",
                    help="keep retrying even if the gateway is only shedding load")
    ap.add_argument("--retries", type=int, default=4,
                    help="retries for a rate-limited (403) page")
    ap.add_argument("--proxy", action="store_true",
                    help="rotate the KR egress pool from crawler/proxies.txt")
    ap.add_argument("--verify", action="store_true",
                    help="check the reproduced algorithm against a real on-wire vector")
    ap.add_argument("--descriptor", default=None,
                    help="file holding the `coupang-app` header (default: crawler/.cache)")
    ap.add_argument("--so", default=os.environ.get("CP_SO_PATH"))
    ap.add_argument("--token-file", default=os.environ.get(
        "CP_TOKEN_FILE", os.path.join(ROOT, "fixtures", "xcps_live_token.txt")))
    a = ap.parse_args()

    so_path = find_so(a.so)
    desc = load_descriptor(a.descriptor)
    signer = OfflineSigner(so_path, a.token_file, desc)
    print(f"[sign] host-side only · so={os.path.basename(so_path)} · "
          f"PCID={pcid_from_descriptor(desc)} · "
          f"enc oracles ready in {signer.boot_s * 1000:.0f} ms · "
          f"frida loaded={sys.modules.get('frida') is not None}")

    if a.verify and not verify(signer):
        return 1
    pool = None
    if a.proxy:
        from proxies import ProxyPool
        pool = ProxyPool()
        if not pool:
            raise SystemExit("--proxy: crawler/proxies.txt is empty/missing")
        print(f"[proxy] rotating {len(pool)} KR egress endpoints")
    rows = collect(signer, a.pages, None if a.no_raw else a.raw_dir, a.out,
                   pool=pool, delay=a.delay, retries=a.retries,
                   keep_trying=a.keep_retrying)
    return 0 if rows else 1


if __name__ == "__main__":
    sys.exit(main())
