"""Parsing and detection fixes. String processing only: no DNS, no connections."""

from __future__ import annotations

import re
import socket
from urllib.parse import urlsplit, urlunsplit

BRANDS: dict[str, set[str]] = {
    "virustotal": {"virustotal.com"},
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"},
    "google": {"google.com", "google.co.in", "accounts.google.com", "mail.google.com"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "outlook.com", "office.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "github": {"github.com", "github.io"},
    "dropbox": {"dropbox.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "metamask": {"metamask.io"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    # Indian banks, payments, commerce, and public services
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
    "digilocker": {"digilocker.gov.in"},
    "flipkart": {"flipkart.com"},
    "zomato": {"zomato.com"},
    "swiggy": {"swiggy.com"},
    "indiapost": {"indiapost.gov.in"},
    "delhivery": {"delhivery.com"},
    "bluedart": {"bluedart.com"},
    "zerodha": {"zerodha.com"},
    "razorpay": {"razorpay.com"},
}

# Unambiguous brands safe to match even when joined without hyphens (e.g. paypalverify.com)
SUBSTRING_BRANDS: frozenset[str] = frozenset(
    {
        "virustotal",
        "paypal",
        "amazon",
        "google",
        "microsoft",
        "facebook",
        "instagram",
        "whatsapp",
        "netflix",
        "linkedin",
        "dropbox",
        "coinbase",
        "binance",
        "metamask",
        "hdfcbank",
        "icicibank",
        "axisbank",
        "pnbindia",
        "bankofbaroda",
        "canarabank",
        "unionbank",
        "indusind",
        "yesbank",
        "phonepe",
        "bhimupi",
        "aadhaar",
        "epfindia",
        "incometax",
        "digilocker",
        "flipkart",
        "indiapost",
        "delhivery",
        "bluedart",
        "zerodha",
        "razorpay",
    }
)

_NUMERIC = re.compile(r"^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$", re.I)
_SECRET = re.compile(
    r"([?&](?:token|key|password|pass|pwd|secret|session|otp|code|sig|auth)=)[^&#]*",
    re.I,
)


def _deobfuscate_homoglyphs(token: str) -> str:
    """Normalize common leetspeak/character lookalikes used in spoofed domains."""
    return (
        token.replace("rn", "m")
        .replace("vv", "w")
        .replace("cl", "d")
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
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
    if any(
        domain in official or hostname in official
        for official in BRANDS.values()
    ):
        return None
    for token in re.split(r"[.-]", hostname.lower()):
        if not token:
            continue
        look = _deobfuscate_homoglyphs(token)
        for brand in BRANDS:
            if brand in (token, look) or one_typo(token, brand) or one_typo(look, brand):
                return brand
            if brand in SUBSTRING_BRANDS and (brand in token or brand in look):
                return brand
    return None


def redact_url(url: str) -> str:
    """Remove passwords and tokens before the URL is stored."""
    url = re.sub(r"^(https?://)[^/?#\\]*@", r"\1***@", url, flags=re.I)
    return _SECRET.sub(r"\1***", url)
