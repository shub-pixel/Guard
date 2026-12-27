"""Parsing and detection fixes. String processing only: no DNS, no connections."""

from __future__ import annotations

import re
import socket
from urllib.parse import urlsplit, urlunsplit

BRANDS: dict[str, set[str]] = {
    "virustotal": {"virustotal.com"},
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "amazon.in"},
    "google": {"google.com", "google.co.in"},
    "apple": {"apple.com"},
    "microsoft": {"microsoft.com"},
    "facebook": {"facebook.com"},
    # Indian banks, payments, and public services
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"},
    "hdfcbank": {"hdfcbank.com", "hdfcbank.in"},
    "icicibank": {"icicibank.com"},
    "axisbank": {"axisbank.com"},
    "kotak": {"kotak.com", "kotakbank.com"},
    "pnbindia": {"pnbindia.in"},
    "bankofbaroda": {"bankofbaroda.in"},
    "canarabank": {"canarabank.com"},
    "unionbank": {"unionbankofindia.co.in"},
    "indusind": {"indusind.com"},
    "yesbank": {"yesbank.in"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "bhimupi": {"bhimupi.org.in"},
    "npci": {"npci.org.in"},
    "irctc": {"irctc.co.in"},
    "uidai": {"uidai.gov.in"},
    "aadhaar": {"uidai.gov.in"},
    "epfindia": {"epfindia.gov.in"},
    "incometax": {"incometax.gov.in"},
}

_NUMERIC = re.compile(r"^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$", re.I)
_SECRET = re.compile(
    r"([?&](?:token|key|password|pass|pwd|secret|session|otp|code|sig|auth)=)[^&#]*",
    re.I,
)


def normalize_url(url: str) -> tuple[str, set[str]]:
    """Read the URL the way a browser does. Returns (url, flags)."""
    flags: set[str] = set()
    cut = re.search(r"[?#]", url)
    end = cut.start() if cut else len(url)
    if "\\" in url[:end]:  # browsers treat \ as / in http(s) URLs
        flags.add("backslash")
        url = url[:end].replace("\\", "/") + url[end:]
    try:
        p = urlsplit(url)
    except ValueError:
        return url, flags
    userinfo, at, hostport = p.netloc.rpartition("@")
    if hostport.startswith("["):
        return url, flags
    host, colon, port = hostport.partition(":")
    host = host.rstrip(".")
    if not host.isascii():
        flags.add("unicode_host")
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return url, flags
    # only full 4-part forms or one large integer, so "123.456" stays rejected
    if _NUMERIC.match(host) and (host.count(".") == 3 or ("." not in host and len(host) >= 8)):
        try:
            dotted = socket.inet_aton(host)  # pure conversion, no network
            dotted = socket.inet_ntoa(dotted)
            if dotted != host:
                flags.add("obfuscated_ip")
                host = dotted
        except OSError:
            pass
    netloc = userinfo + at + host + colon + port
    return urlunsplit((p.scheme, netloc, p.path, p.query, p.fragment)), flags


def one_typo(word: str, brand: str) -> bool:
    """True if one letter is missing, added, changed or swapped."""
    if word == brand or len(brand) < 6 or abs(len(word) - len(brand)) > 1:
        return False
    i = 0
    while i < min(len(word), len(brand)) and word[i] == brand[i]:
        i += 1
    a, b = word[i:], brand[i:]
    swapped = a[:2] == b[:2][::-1] and a[2:] == b[2:]
    return a[1:] == b[1:] or a[1:] == b or a == b[1:] or swapped


def impersonated_brand(hostname: str, domain: str) -> str | None:
    """Return the brand a hostname imitates, or None."""
    if any(domain in official for official in BRANDS.values()):
        return None
    for token in re.split(r"[.-]", hostname.lower()):
        look = token.replace("rn", "m").replace("0", "o").replace("1", "l")
        for brand in BRANDS:
            if brand in (token, look) or one_typo(token, brand):
                return brand
    return None


def redact_url(url: str) -> str:
    """Remove passwords and tokens before the URL is stored."""
    url = re.sub(r"^(https?://)[^/?#\\]*@", r"\1***@", url, flags=re.I)
    return _SECRET.sub(r"\1***", url)
