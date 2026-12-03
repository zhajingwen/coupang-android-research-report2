#!/usr/bin/env python3
"""
cmapi.coupang.com client — signed requests, admission classification, retry, sid.

This is the shared transport used by coupang_crawler.py for every live route:

    GET /v3/intro                                   -> guest sid bootstrap
    GET /v3/categories/all                          -> category tree
    GET /v3/review/bestReview                       -> best reviews
    GET /v3/review/rating-total-summary             -> rating summary
    GET /modular/v1/pages/32/home/main              -> home feed (paged)
    GET /modular/v1/pages/11/products/brand-shop    -> brand product list

Two 403 species are distinguished (they need opposite reactions):
  * EDGE 403   — Akamai page cites errors.edgesuite.net -> rotate IP / TLS fp, retry
  * GATEWAY 403 — JSON rCode RET9999 -> route x device-trust admission (Play Integrity
                   STRONG); deterministic, never retried (see docs/API-INVENTORY.md)

Retry policy (docs/ANALYSIS-AND-DESIGN.md §2.3-2.4):
  * 5xx / 429 / timeouts / EDGE 403 -> exponential backoff with jitter, rotate proxy
  * GATEWAY 403 / business rCode    -> fail fast, no retry
  * empty shell on a 200            -> refresh sid once, then retry content
  * monotonic x-cp-s counter        -> one signature per request, never replayed
"""
from __future__ import annotations

import json
import os
import random
import sys
import time
import urllib.parse
from typing import Any, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

HOST = "https://cmapi.coupang.com"
RET_OK = {None, "", "0", "RET0000"}


# --------------------------------------------------------------------------- #
# Errors — one class per remediation, so callers never blind-retry
# --------------------------------------------------------------------------- #
class CmapError(Exception):
    """Base: request failed and should not be retried as-is."""


class EdgeBlocked(CmapError):
    """Akamai / edge fingerprint rejection — retryable with rotation."""


class GatewayDenied(CmapError):
    """Route x device-trust admission (RET9999). Deterministic — never retry."""


class SessionExpired(CmapError):
    """Stale/failed guest session — caller should bootstrap a fresh sid."""


class SignError(CmapError):
    """Signing backend unavailable or returned a non-zero code."""


# --------------------------------------------------------------------------- #
# HTTP (curl_cffi for the app-like TLS fingerprint; requests as fallback)
# --------------------------------------------------------------------------- #
def _http_get(url: str, headers: dict, proxies: Optional[dict], timeout: float):
    try:
        from curl_cffi import requests as creq  # L1: JA3/JA4-shaped TLS
        return creq.get(url, headers=headers, proxies=proxies,
                        impersonate="chrome", timeout=timeout)
    except ImportError:
        import requests  # dev fallback; real app fingerprint needs curl_cffi
        print("[http] WARNING: curl_cffi not installed — falling back to `requests` "
              "without the app TLS fingerprint; Akamai (L1) will likely 403. "
              "`pip install curl_cffi` for live mode.", file=sys.stderr)
        return requests.get(url, headers=headers, proxies=proxies, timeout=timeout)


def _body_text(resp) -> str:
    try:
        return resp.text or ""
    except Exception:
        return ""


def classify_403(resp) -> Exception:
    """Split the two 403 species by their body signature."""
    body = _body_text(resp)
    if "edgesuite.net" in body or "errors.edgesuite" in body:
        return EdgeBlocked("edge 403 (Akamai) — rotate IP/fingerprint")
    return GatewayDenied(
        "gateway 403 (route x device-trust admission; Play Integrity STRONG) — "
        "deterministic, not retried")


# --------------------------------------------------------------------------- #
# Small JSON walkers (sid discovery / pagination / defensive extraction)
# --------------------------------------------------------------------------- #
def find_key(obj: Any, name: str, _depth: int = 0) -> Any:
    """First non-empty value for `name` anywhere in a JSON tree."""
    if _depth > 15:
        return None
    if isinstance(obj, dict):
        if name in obj and obj[name] not in (None, "", [], {}):
            return obj[name]
        for v in obj.values():
            got = find_key(v, name, _depth + 1)
            if got not in (None, "", [], {}):
                return got
    elif isinstance(obj, list):
        for it in obj:
            got = find_key(it, name, _depth + 1)
            if got not in (None, "", [], {}):
                return got
    return None


def find_sid(payload: Any) -> Optional[str]:
    """Guest session id under any of the names Coupang has used (defensive)."""
    for name in ("sid", "sessionId", "cartSessionId", "session_id", "cart_session_id"):
        v = find_key(payload, name)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


# --------------------------------------------------------------------------- #
# Client
# --------------------------------------------------------------------------- #
class CmapClient:
    """Signed cmapi transport. `signer` is a backend name (oracle/frida/offline/none)."""

    def __init__(self, signer: str = "oracle", proxies=None, retries: int = 3,
                 timeout: float = 60.0, dry_run: bool = False,
                 raw_dir: Optional[str] = None, verbose: bool = True):
        from signer import build_signed_headers, get_backend
        self._build_headers = build_signed_headers
        self._get_backend = get_backend
        self.signer = signer
        self.proxies = proxies
        self.retries = max(1, retries)
        self.timeout = timeout
        self.dry_run = dry_run
        self.raw_dir = raw_dir
        self.verbose = verbose
        self.sid: Optional[str] = None
        self.stats = {"ok": 0, "edge403": 0, "gateway403": 0, "empty": 0,
                      "retries": 0, "errors": 0}

    # -- logging ----------------------------------------------------------- #
    def _log(self, msg: str) -> None:
        if self.verbose:
            print(msg)

    # -- sid --------------------------------------------------------------- #
    def bootstrap_sid(self) -> str:
        """GET /v3/intro -> guest sid. No login, low device trust (L4)."""
        payload = self._get("/v3/intro", need_sid=False, refresh_on_empty=False,
                            raw_name="intro")
        sid = find_sid(payload or {})
        if not sid:
            raise SessionExpired("sid not found in /v3/intro response "
                                 "(schema may have changed; raw saved if --raw-dir)")
        self.sid = sid
        self._log(f"[sid] guest session established: {sid[:6]}...({len(sid)} chars)")
        return sid

    def _refresh_sid(self) -> None:
        self._log("[sid] empty shell -> refreshing guest session")
        self.bootstrap_sid()

    # -- request ----------------------------------------------------------- #
    def _get(self, path: str, params: Optional[dict] = None, need_sid: bool = True,
             refresh_on_empty: bool = True, raw_name: Optional[str] = None) -> Any:
        from signer import build_url_path  # join query in ONE place (s1 signs it)

        if need_sid and not self.sid and not self.dry_run:
            self.bootstrap_sid()

        if self.dry_run:
            query = dict(params or {})
            url_path = build_url_path(path, query)
            headers = self._build_headers("GET", url_path, backend="none", dry_run=True)
            self._log(f"[dry-run] GET {HOST + url_path}")
            self._log(f"[dry-run] headers: {', '.join(sorted(headers))}  (+ x-cp-s)")
            return None

        refreshed = False
        attempt = 0
        while True:
            attempt += 1
            # rebuild the URL each attempt: sid may have been refreshed, and the
            # canonical signature must cover the exact final path + query
            query = dict(params or {})
            if need_sid and self.sid:
                query.setdefault("cartSessionId", self.sid)
            url_path = build_url_path(path, query)
            url = HOST + url_path

            headers = self._build_headers("GET", url_path, backend=self.signer)
            proxy = self.proxies.next() if self.proxies else None
            pdict = self.proxies.as_dict(proxy) if self.proxies else None
            try:
                resp = _http_get(url, headers, pdict, self.timeout)
            except Exception as e:  # timeout / connection / proxy failure
                if attempt <= self.retries:
                    self.stats["retries"] += 1
                    self._backoff(attempt, f"transport error: {type(e).__name__}")
                    continue
                self.stats["errors"] += 1
                raise CmapError(f"transport failed after {attempt} attempts: {e}") from e

            code = getattr(resp, "status_code", 0)

            if code == 200:
                payload = self._parse_json(resp, raw_name)
                rcode = payload.get("rCode") if isinstance(payload, dict) else None
                if rcode not in RET_OK:
                    self.stats["errors"] += 1
                    raise CmapError(f"business error {rcode} on {url_path}")
                if refresh_on_empty and self._is_empty_shell(payload) and not refreshed:
                    self.stats["empty"] += 1
                    self._refresh_sid()
                    refreshed = True
                    attempt -= 1  # refresh retry is free, don't spend the retry budget
                    continue
                self.stats["ok"] += 1
                return payload

            if code == 403:
                err = classify_403(resp)
                if isinstance(err, EdgeBlocked):
                    self.stats["edge403"] += 1
                    if attempt <= self.retries:
                        self.stats["retries"] += 1
                        self._backoff(attempt, str(err))
                        continue
                    self.stats["errors"] += 1
                    raise err
                self.stats["gateway403"] += 1
                self.stats["errors"] += 1
                raise err  # deterministic — never retried

            if code in (429, 500, 502, 503, 504):
                if attempt <= self.retries:
                    self.stats["retries"] += 1
                    self._backoff(attempt, f"HTTP {code}")
                    continue
                self.stats["errors"] += 1
                raise CmapError(f"HTTP {code} after {attempt} attempts on {url_path}")

            self.stats["errors"] += 1
            raise CmapError(f"HTTP {code} on {url_path}: {_body_text(resp)[:160]}")

    def _backoff(self, attempt: int, why: str) -> None:
        delay = min(30.0, (2 ** attempt) * 0.5) * (0.5 + random.random())
        self._log(f"[retry {attempt}] {why} -> sleeping {delay:.1f}s")
        time.sleep(delay)

    def _parse_json(self, resp, raw_name: Optional[str]) -> Any:
        try:
            payload = resp.json()
        except Exception:
            body = _body_text(resp)[:200]
            raise CmapError(f"200 but non-JSON body: {body!r}")
        if raw_name and self.raw_dir:
            self._save_raw(raw_name, payload)
        return payload

    def _save_raw(self, name: str, payload: Any) -> None:
        if not self.raw_dir:
            return
        os.makedirs(self.raw_dir, exist_ok=True)
        safe = "".join(c if c.isalnum() or c in "-_.|" else "_" for c in name)
        # `nextPageKey` cursors are long base64 blobs -> filesystem-safe short name
        if len(safe) > 60:
            import hashlib
            safe = safe[:48] + "_" + hashlib.sha1(name.encode()).hexdigest()[:10]
        fp = os.path.join(self.raw_dir, f"{safe}.json")
        with open(fp, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False)
        self._log(f"[raw] saved {fp}")

    @staticmethod
    def _is_empty_shell(payload: Any) -> bool:
        """Stale sid yields 200 with an empty rData / no entities (docs §1.3)."""
        if not isinstance(payload, dict):
            return True
        rdata = payload.get("rData")
        if rdata in (None, {}, []):
            return True
        if isinstance(rdata, dict):
            for k in ("entityList", "list", "items", "products"):
                v = rdata.get(k)
                if isinstance(v, list) and v:
                    return False
                if isinstance(v, dict) and v:
                    return False
        return False

    # -- convenience wrappers (one per admitted route) --------------------- #
    def intro(self) -> Any:
        return self._get("/v3/intro", need_sid=False, refresh_on_empty=False,
                         raw_name="intro")

    def categories_all(self) -> Any:
        return self._get("/v3/categories/all", raw_name="categories")

    def best_review(self, product_id: str, item_id: str = "",
                    vendor_item_id: str = "") -> Any:
        params = {"productId": product_id}
        if item_id:
            params["itemId"] = item_id
        if vendor_item_id:
            params["vendorItemId"] = vendor_item_id
        return self._get("/v3/review/bestReview", params, raw_name=f"reviews_{product_id}")

    def rating_summary(self, product_id: str) -> Any:
        return self._get("/v3/review/rating-total-summary",
                         {"productId": product_id}, raw_name=f"rating_{product_id}")

    def home_main(self, page: int = 1, next_key: str = "") -> Any:
        params = {"apiCall": "true"}
        if next_key:
            params["nextPageKey"] = next_key
        name = f"home_p{page}" if not next_key else f"home_p{page}_{next_key.replace('|', '-')}"
        return self._get("/modular/v1/pages/32/home/main", params, raw_name=name)

    def brand_shop(self, brand: str, next_key: str = "", page: int = 1) -> Any:
        params = {"brandName": brand}
        if next_key:
            params["nextPageKey"] = next_key
        q = urllib.parse.quote(brand)
        name = f"brand_{q}_p{page}"
        return self._get("/modular/v1/pages/11/products/brand-shop", params,
                         raw_name=name)

    # -- report ------------------------------------------------------------ #
    def print_stats(self) -> None:
        s = self.stats
        self._log(f"[stats] ok={s['ok']} retries={s['retries']} "
                  f"empty={s['empty']} edge403={s['edge403']} "
                  f"gateway403={s['gateway403']} errors={s['errors']}")

    def close(self) -> None:
        try:
            from signer import close_backends
            close_backends()
        except Exception:
            pass
