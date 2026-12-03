#!/usr/bin/env python3
"""
Korea egress proxy pool — loads proxies.txt and hands out rotating proxies.

Satisfies the L2 (geo) gate: Coupang requires a Korean egress IP. The pool mixes
QuantumProxies mobile (sticky per SID, ~10 min TTL) and a Geonode KR endpoint.

Line format (proxies.txt):  host:port:user:pass
The user segment may itself contain ':'? No — user/pass never contain ':', so we
split host/port off the front and user/pass off the back around a single password.
Returns requests-style dicts: {"http": url, "https": url}.

CLI self-test (verifies each proxy's egress IP + country, needs network):
    python3 proxies.py --check
"""
from __future__ import annotations

import itertools
import os
import random
from typing import Iterator, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_FILE = os.path.join(HERE, "proxies.txt")


def _parse_line(line: str) -> Optional[str]:
    """`host:port:user:pass` -> `http://user:pass@host:port` (None if malformed)."""
    parts = line.strip().split(":")
    if len(parts) < 4:
        return None
    host, port, user = parts[0], parts[1], parts[2]
    password = ":".join(parts[3:])  # tolerate ':' in password, though ours have none
    return f"http://{user}:{password}@{host}:{port}"


def load(path: str = DEFAULT_FILE) -> list[str]:
    """Return proxy URLs from the config file (skips comments/blanks)."""
    if not os.path.exists(path):
        return []
    out: list[str] = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            url = _parse_line(line)
            if url:
                out.append(url)
    return out


class ProxyPool:
    """Rotating pool. `.next()` cycles; `.as_dict()` wraps for requests/curl_cffi."""

    def __init__(self, urls: Optional[list[str]] = None, shuffle: bool = True):
        self.urls = list(urls if urls is not None else load())
        if shuffle:
            random.shuffle(self.urls)
        self._cycle: Iterator[str] = itertools.cycle(self.urls) if self.urls else iter(())

    def __bool__(self) -> bool:
        return bool(self.urls)

    def __len__(self) -> int:
        return len(self.urls)

    def next(self) -> Optional[str]:
        return next(self._cycle, None)

    @staticmethod
    def as_dict(url: Optional[str]) -> Optional[dict]:
        return {"http": url, "https": url} if url else None


def _check() -> int:
    """Hit ipinfo.io through each proxy and print egress IP + country."""
    try:
        from curl_cffi import requests as creq
    except ImportError:
        creq = None  # fall back to urllib below

    urls = load()
    if not urls:
        print("no proxies in", DEFAULT_FILE)
        return 1
    print(f"checking {len(urls)} proxies...\n")
    ok = 0
    for url in urls:
        tag = url.split("@", 1)[-1]
        try:
            if creq:
                r = creq.get("https://ipinfo.io/json",
                             proxies={"http": url, "https": url},
                             impersonate="chrome", timeout=25)
                d = r.json()
            else:
                import json as _j
                import urllib.request as _u
                h = _u.ProxyHandler({"http": url, "https": url})
                d = _j.load(_u.build_opener(h).open("https://ipinfo.io/json", timeout=25))
            country = d.get("country")
            mark = "OK " if country == "KR" else "!! "
            ok += country == "KR"
            print(f"  {mark} {tag:<42} -> {d.get('ip'):<16} {country} {d.get('org','')}")
        except Exception as e:
            print(f"  xx  {tag:<42} -> {type(e).__name__}: {str(e)[:50]}")
    print(f"\n{ok}/{len(urls)} returned a Korean IP")
    return 0


if __name__ == "__main__":
    import sys
    if "--check" in sys.argv:
        sys.exit(_check())
    for u in load():
        print(u.split("@", 1)[-1], "<-", u.split("//", 1)[1].split(":", 1)[0])
