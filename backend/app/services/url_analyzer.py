"""Static, string-based URL analysis engine for PhishGuard.

This module intentionally uses only Python standard library modules to inspect
URL structure and lexical patterns. It never resolves DNS, opens sockets,
fetches remote pages, or executes submitted URLs.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from app.services.hardening import impersonated_brand, normalize_url, redact_url

MAX_URL_LENGTH = 2048
LONG_URL_THRESHOLD = 75
EXCESSIVE_SUBDOMAIN_THRESHOLD = 3
EXCESSIVE_ENCODING_THRESHOLD = 3

LOW_RISK_DISCLAIMER = (
    "A low-risk score does not guarantee that a URL is safe. LinkSecure "
    "performs static, string-based analysis only and cannot verify live website "
    "content, domain ownership, or current threat intelligence feeds."
)

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "bitly.com",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "adf.ly",
        "rb.gy",
        "cutt.ly",
        "shorturl.at",
        "tiny.cc",
        "lnkd.in",
        "rebrand.ly",
        "soo.gd",
        "v.gd",
        "s.id",
        "bl.ink",
        "clk.sh",
        "tr.im",
        "short.io",
        "t.ly",
        "clck.ru",
        "kutt.it",
        "dub.sh",
        "dub.co",
        "ln.run",
        "qr.ae",
    }
)

SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "update",
    "confirm",
    "banking",
    "password",
    "credential",
    "wallet",
    "recover",
    "suspended",
    "unlock",
    "billing",
    "invoice",
    "webscr",
    "auth",
    "authenticate",
    "support-desk",
)

COMMON_SECOND_LEVEL_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "co.in",
        "org.in",
        "gov.in",
        "ac.in",
        "net.in",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.br",
        "com.mx",
        "co.nz",
        "co.za",
    }
)

HIGH_ABUSE_TLDS: frozenset[str] = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "click",
        "zip",
        "mov",
        "work",
        "buzz",
        "icu",
        "cam",
        "cfd",
        "sbs",
        "cyou",
        "pw",
        "rest",
        "monster",
        "quest",
        "vip",
        "loan",
        "men",
        "win",
        "bid",
        "xin",
    }
)

EPHEMERAL_TUNNEL_DOMAINS: frozenset[str] = frozenset(
    {
        "trycloudflare.com",
        "cfargotunnel.com",
        "ngrok.io",
        "ngrok.app",
        "ngrok-free.app",
        "ngrok-free.dev",
        "loca.lt",
        "localtunnel.me",
        "serveo.net",
        "lhr.life",
        "localhost.run",
        "pinggy.link",
        "pinggy.io",
        "pagekite.me",
        "bore.pub",
        "tunnelmole.net",
        "telebit.io",
        "devtunnels.ms",
        "duckdns.org",
        "ddns.net",
        "no-ip.org",
        "no-ip.biz",
        "zapto.org",
        "hopto.org",
        "sytes.net",
        "bounceme.net",
        "dynu.net",
        "freedns.afraid.org",
    }
)

SHARED_HOSTING_DOMAINS: frozenset[str] = frozenset(
    {
        "pages.dev",
        "workers.dev",
        "r2.dev",
        "web.app",
        "firebaseapp.com",
        "netlify.app",
        "vercel.app",
        "onrender.com",
        "herokuapp.com",
        "glitch.me",
        "repl.co",
        "replit.app",
        "github.io",
        "gitlab.io",
        "surge.sh",
        "000webhostapp.com",
        "infinityfreeapp.com",
        "epizy.com",
        "rf.gd",
        "weebly.com",
        "weeblysite.com",
        "wixsite.com",
        "blogspot.com",
        "sites.google.com",
        "godaddysites.com",
        "carrd.co",
        "notion.site",
        "webflow.io",
        "azurewebsites.net",
        "s3.amazonaws.com",
        "storage.googleapis.com",
        "blob.core.windows.net",
    }
)

WEIGHTS: dict[str, int] = {
    "http_usage": 10,
    "ip_hostname": 25,
    "excessive_length": 10,
    "suspicious_keywords": 10,
    "excessive_subdomains": 15,
    "url_shortener": 10,
    "punycode_hostname": 20,
    "at_symbol": 20,
    "encoded_characters": 10,
    "suspicious_hostname_patterns": 10,
    "suspicious_symbols": 5,
    "brand_impersonation": 30,
    "backslash": 30,
    "unicode_host": 20,
    "obfuscated_ip": 20,
    "ephemeral_tunnel_host": 35,
    "shared_hosting_domain": 20,
    "suspicious_path_lure": 10,
    "nested_redirect_url": 20,
    "non_standard_port": 15,
}

_HEX_ENCODING_RE = re.compile(r"%[0-9a-fA-F]{2}")
_HOSTNAME_LABEL_RE = re.compile(r"^[a-zA-Z0-9-]{1,63}$")
_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")


def validate_url(url: str) -> tuple[bool, str | None]:
    """Validate that a submitted string is a safe, well-formed HTTP/HTTPS URL."""
    if not isinstance(url, str):
        return False, "URL must be a string."

    cleaned = url.strip()
    if not cleaned:
        return False, "Please enter a URL to scan."

    if len(cleaned) > MAX_URL_LENGTH:
        return False, f"URL exceeds the maximum allowed length of {MAX_URL_LENGTH} characters."

    if _CONTROL_OR_SPACE_RE.search(cleaned):
        return False, "URL contains whitespace or invalid control characters."

    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return False, "Malformed URL could not be parsed."

    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        return False, "URL must start with http:// or https://."

    if not parsed.netloc:
        return False, "URL is missing a valid hostname."

    try:
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError:
        return False, "URL contains an invalid hostname or port."

    if not hostname:
        return False, "URL is missing a valid hostname."

    # Allow valid IPv4/IPv6 addresses or structurally valid DNS hostnames
    if is_ip_address(hostname):
        return True, None

    if len(hostname) > 253 or hostname.startswith(".") or hostname.endswith("."):
        return False, "Hostname format is invalid."

    labels = hostname.split(".")
    if len(labels) < 2:
        return False, "Hostname must include a valid domain and top-level domain."

    for label in labels:
        if not label or not _HOSTNAME_LABEL_RE.match(label):
            return False, "Hostname contains invalid characters or empty labels."
        if label.startswith("-") or label.endswith("-"):
            return False, "Hostname labels cannot start or end with a hyphen."

    if labels[-1].isdigit():
        return False, "Top-level domain cannot be purely numeric."

    return True, None


def extract_hostname(url: str) -> str:
    """Extract the normalized lowercase hostname from a validated URL."""
    parsed = urlparse(url.strip())
    return (parsed.hostname or "").lower()


def is_ip_address(hostname: str) -> bool:
    """Return True if the hostname is an IPv4 or IPv6 literal address."""
    if not hostname:
        return False
    stripped = hostname.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        return False


def extract_domain(hostname: str) -> str:
    """Extract the registrable domain from a hostname using suffix heuristics."""
    if not hostname:
        return ""
    if is_ip_address(hostname):
        return hostname

    labels = hostname.lower().strip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)

    last_two = ".".join(labels[-2:])
    if last_two in COMMON_SECOND_LEVEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])

    return last_two


def is_https(url: str) -> bool:
    """Return True when the URL uses the HTTPS scheme."""
    parsed = urlparse(url.strip())
    return parsed.scheme.lower() == "https"


def analyze_url_length(url: str) -> dict[str, Any]:
    """Measure URL length and determine whether it exceeds heuristic thresholds."""
    length = len(url.strip())
    return {
        "length": length,
        "is_excessive": length > LONG_URL_THRESHOLD,
        "threshold": LONG_URL_THRESHOLD,
    }


def detect_suspicious_keywords(url: str) -> list[str]:
    """Find phishing-associated keywords in the URL (case-insensitive, deduplicated)."""
    lowered = url.lower()
    matched: list[str] = []
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in lowered and keyword not in matched:
            matched.append(keyword)
    return matched


def detect_suspicious_symbols(url: str) -> list[str]:
    """Identify unusual or deceptive symbols commonly used in URL obfuscation."""
    parsed = urlparse(url.strip())
    hostname = (parsed.hostname or "").lower()
    found: list[str] = []

    if "@" in url:
        found.append("@ (userinfo/obfuscation symbol)")
    if "//" in parsed.path:
        found.append("// (extra double slash in path)")
    if hostname.count("-") >= 3:
        found.append("- (multiple hyphens in hostname)")
    if "%" in url and len(_HEX_ENCODING_RE.findall(url)) >= EXCESSIVE_ENCODING_THRESHOLD:
        found.append("% (multiple percent-encoded characters)")
    if any(ch in url for ch in ("~", ";", "!")):
        found.append("special delimiters (~, ;, or !)")
    if url.count("?") > 1:
        found.append("? (multiple query delimiters)")

    return found


def count_subdomains(hostname: str) -> int:
    """Count subdomain labels preceding the base registrable domain."""
    if not hostname or is_ip_address(hostname):
        return 0
    domain = extract_domain(hostname)
    if not domain or hostname == domain:
        return 0
    hostname_labels = hostname.lower().split(".")
    domain_labels = domain.split(".")
    return max(0, len(hostname_labels) - len(domain_labels))


def detect_url_shortener(hostname: str) -> bool:
    """Return True if the hostname or base domain belongs to a known URL shortener."""
    if not hostname or is_ip_address(hostname):
        return False
    lowered = hostname.lower()
    domain = extract_domain(lowered)
    return lowered in URL_SHORTENERS or domain in URL_SHORTENERS


def detect_ephemeral_tunnel(hostname: str) -> bool:
    """Return True if the hostname uses a temporary tunnel or free dynamic DNS service."""
    if not hostname or is_ip_address(hostname):
        return False
    lowered = hostname.lower()
    domain = extract_domain(lowered)
    return (
        lowered in EPHEMERAL_TUNNEL_DOMAINS
        or domain in EPHEMERAL_TUNNEL_DOMAINS
        or any(lowered.endswith("." + item) for item in EPHEMERAL_TUNNEL_DOMAINS)
    )


def detect_shared_hosting(hostname: str) -> bool:
    """Return True if the hostname is a free/shared hosting or site-builder subdomain."""
    if not hostname or is_ip_address(hostname):
        return False
    lowered = hostname.lower()
    domain = extract_domain(lowered)
    return (
        lowered in SHARED_HOSTING_DOMAINS
        or domain in SHARED_HOSTING_DOMAINS
        or any(lowered.endswith("." + item) for item in SHARED_HOSTING_DOMAINS)
    )


_STATIC_PHISH_PATH_RE = re.compile(
    r"/(?:login|signin|sign-in|verify|verification|auth|account|update|confirm|webscr|secure)[^/]*\.(?:html?|php|asp|aspx)$",
    re.I,
)
_EXECUTABLE_LURE_RE = re.compile(r"\.(?:apk|exe|scr|msi|bat|cmd|ps1|vbs|hta)$", re.I)


def detect_suspicious_path_lure(path: str) -> str | None:
    """Detect static phishing-kit HTML/PHP login filenames or executable payload paths."""
    lowered = (path or "").lower()
    if _EXECUTABLE_LURE_RE.search(lowered):
        return "Executable or mobile installer file extension in URL path"
    if _STATIC_PHISH_PATH_RE.search(lowered):
        return "Static credential-style filename (e.g. login.html / verify.php) in URL path"
    return None


_NESTED_URL_RE = re.compile(r"(?:https?://|https?%3a%2f%2f)", re.I)


def detect_nested_redirect_url(query: str, fragment: str) -> bool:
    """Return True if query or fragment embeds another HTTP/HTTPS URL (open-redirect wrapper)."""
    combined = f"{query or ''} {fragment or ''}"
    return bool(_NESTED_URL_RE.search(combined))


def detect_punycode(hostname: str) -> bool:
    """Return True if any hostname label uses IDN Punycode (xn-- prefix)."""
    if not hostname:
        return False
    return any(label.lower().startswith("xn--") for label in hostname.split("."))


def detect_at_symbol(url: str) -> bool:
    """Return True if the URL contains an '@' symbol."""
    return "@" in url


def analyze_encoded_characters(url: str) -> dict[str, Any]:
    """Analyze percent-encoded sequences (%XX) in the URL."""
    matches = _HEX_ENCODING_RE.findall(url)
    return {
        "count": len(matches),
        "samples": matches[:10],
        "is_excessive": len(matches) >= EXCESSIVE_ENCODING_THRESHOLD,
    }


def detect_suspicious_hostname_patterns(hostname: str) -> list[str]:
    """Detect structural anomalies in the hostname such as excessive hyphens or risky TLDs."""
    if not hostname or is_ip_address(hostname):
        return []

    patterns: list[str] = []
    lowered = hostname.lower()
    labels = lowered.split(".")
    domain = extract_domain(lowered)
    tld = labels[-1] if labels else ""

    hyphen_count = lowered.count("-")
    if hyphen_count >= 3:
        patterns.append(f"Multiple hyphens in hostname ({hyphen_count} hyphens)")

    if any("--" in label and not label.startswith("xn--") for label in labels):
        patterns.append("Consecutive hyphens in hostname label")

    if len(lowered) > 45:
        patterns.append(f"Unusually long hostname ({len(lowered)} characters)")

    if tld in HIGH_ABUSE_TLDS:
        patterns.append(f"Frequently abused top-level domain (.{tld})")

    # Brand/security-style multi-word hyphenated domain heuristic
    domain_root = domain.split(".")[0] if domain else ""
    if "-" in domain_root and any(kw in domain_root for kw in ("login", "secure", "verify", "bank", "account", "support", "update")):
        patterns.append("Security or action keyword combined with hyphen in domain name")

    # Digit-heavy random-looking domain label (e.g. login849201.com, auth-928173.net)
    if any(re.search(r"[a-z]", lbl) and len(re.findall(r"\d", lbl)) >= 4 for lbl in labels[:-1]):
        patterns.append("Random or digit-heavy hostname label")

    return patterns


def classify_risk(score: int) -> str:
    """Map a normalized 0-100 risk score to LinkSecure's three risk tiers."""
    if score >= 60:
        return "HIGH RISK"
    if score >= 30:
        return "MEDIUM RISK"
    return "LOW RISK"


def _build_recommendations(
    risk_level: str,
    uses_https: bool,
    has_ip: bool,
    is_shortener: bool,
    has_punycode: bool,
    has_at: bool,
    keywords: list[str],
    subdomain_num: int,
    is_tunnel: bool = False,
) -> list[str]:
    """Generate clear, actionable user guidance tailored to detected indicators."""
    recommendations: list[str] = []

    if risk_level == "HIGH RISK":
        recommendations.append(
            "Do not enter passwords, payment details, or personal information on this link."
        )
        recommendations.append(
            "Navigate directly to the organization's official website by typing its known address into your browser."
        )
    elif risk_level == "MEDIUM RISK":
        recommendations.append(
            "Verify the sender and the exact domain spelling before interacting with this URL."
        )

    if not uses_https:
        recommendations.append(
            "This URL uses unencrypted HTTP. Never submit sensitive credentials over non-HTTPS connections."
        )
    if has_ip:
        recommendations.append(
            "Legitimate consumer services rarely ask users to log in via a raw IP address. Treat this link with caution."
        )
    if is_shortener:
        recommendations.append(
            "URL shorteners hide the final destination. Confirm who shared the link or preview it in a safe link expander before clicking."
        )
    if is_tunnel:
        recommendations.append(
            "Temporary tunnel and dynamic DNS domains (such as trycloudflare.com or ngrok) expose private servers directly and are frequently used for disposable phishing pages. Never sign in on unsolicited tunnel links."
        )
    if has_punycode:
        recommendations.append(
            "Punycode domains (xn--) can impersonate familiar brands using lookalike international characters. Inspect every character carefully."
        )
    if has_at:
        recommendations.append(
            "URLs containing '@' can disguise the true destination host after the '@' symbol."
        )
    if keywords or subdomain_num >= EXCESSIVE_SUBDOMAIN_THRESHOLD:
        recommendations.append(
            "Focus on the main domain immediately before the first '/' (e.g., example.com), not misleading words or subdomains before it."
        )

    recommendations.append(
        "Use a password manager and enable multi-factor authentication (MFA) to reduce the impact of spoofed login pages."
    )
    return recommendations


def analyze_url(url: str) -> dict[str, Any]:
    """Perform complete static heuristic analysis on a URL and return a structured report.

    Raises ValueError if the URL fails validation.
    """
    cleaned_url = url.strip() if isinstance(url, str) else ""
    submitted_url = cleaned_url
    cleaned_url, flags = normalize_url(cleaned_url)
    is_valid, error_message = validate_url(cleaned_url)
    if not is_valid:
        raise ValueError(error_message or "Invalid URL.")

    parsed = urlparse(cleaned_url)
    hostname = extract_hostname(cleaned_url)
    domain = extract_domain(hostname)
    https_enabled = is_https(cleaned_url)
    length_info = analyze_url_length(cleaned_url)
    ip_based = is_ip_address(hostname)
    keywords = detect_suspicious_keywords(cleaned_url)
    symbols = detect_suspicious_symbols(cleaned_url)
    subdomain_num = count_subdomains(hostname)
    shortener = detect_url_shortener(hostname)
    tunnel_host = detect_ephemeral_tunnel(hostname)
    shared_host = detect_shared_hosting(hostname)
    path_lure = detect_suspicious_path_lure(parsed.path)
    nested_redirect = detect_nested_redirect_url(parsed.query, parsed.fragment)
    non_standard_port = parsed.port not in (None, 80, 443)
    punycode = detect_punycode(hostname)
    at_symbol = detect_at_symbol(cleaned_url)
    encoded_info = analyze_encoded_characters(cleaned_url)
    hostname_patterns = detect_suspicious_hostname_patterns(hostname)

    detected_indicators: list[dict[str, Any]] = []
    positive_indicators: list[dict[str, Any]] = []
    counted_keys: set[str] = set()
    raw_score = 0

    def add_risk(key: str, title: str, description: str, severity: str) -> None:
        nonlocal raw_score
        if key in counted_keys:
            return
        counted_keys.add(key)
        weight = WEIGHTS.get(key, 0)
        raw_score += weight
        detected_indicators.append(
            {
                "id": key,
                "title": title,
                "description": description,
                "severity": severity,
                "weight": weight,
            }
        )

    # Evaluate risk indicators (each category counted at most once)
    if not https_enabled:
        add_risk(
            "http_usage",
            "Insecure HTTP protocol (no HTTPS)",
            "The URL uses unencrypted HTTP instead of HTTPS. Data sent over HTTP is not encrypted in transit.",
            "medium",
        )
    else:
        positive_indicators.append(
            {
                "id": "https_enabled",
                "title": "Uses HTTPS encryption",
                "description": "The URL specifies HTTPS, which encrypts traffic between your browser and the server (though phishing sites can also obtain HTTPS certificates).",
            }
        )

    if ip_based:
        add_risk(
            "ip_hostname",
            "IP address used instead of domain name",
            f"The hostname ({hostname}) is a raw IP address. Attackers frequently use raw IPs to hide ownership or evade domain-based filters.",
            "high",
        )
    else:
        positive_indicators.append(
            {
                "id": "domain_hostname",
                "title": "Standard domain name structure",
                "description": "The URL uses a readable domain name rather than a raw IP address.",
            }
        )

    if length_info["is_excessive"]:
        add_risk(
            "excessive_length",
            f"Unusually long URL ({length_info['length']} characters)",
            f"URLs longer than {LONG_URL_THRESHOLD} characters are sometimes used to obscure the real domain or hide tracking/redirect parameters.",
            "medium",
        )
    else:
        positive_indicators.append(
            {
                "id": "normal_length",
                "title": f"Reasonable URL length ({length_info['length']} characters)",
                "description": "The URL length falls within normal bounds and does not appear padded to hide destinations.",
            }
        )

    if keywords:
        preview = ", ".join(keywords[:5])
        suffix = f" (+{len(keywords) - 5} more)" if len(keywords) > 5 else ""
        add_risk(
            "suspicious_keywords",
            "Phishing-related keywords detected",
            f"Found sensitive action/trust words ({preview}{suffix}). Legitimate sites also use these words, so check whether the base domain truly belongs to the service.",
            "medium",
        )

    if subdomain_num >= EXCESSIVE_SUBDOMAIN_THRESHOLD:
        add_risk(
            "excessive_subdomains",
            f"Multiple nested subdomains ({subdomain_num} subdomains)",
            f"The hostname has {subdomain_num} subdomains before '{domain}'. Phishing links often stack brand names as subdomains to look authentic.",
            "high",
        )
    elif not ip_based:
        positive_indicators.append(
            {
                "id": "normal_subdomains",
                "title": f"Low subdomain depth ({subdomain_num} subdomain{'s' if subdomain_num != 1 else ''})",
                "description": "The hostname does not stack excessive subdomains to impersonate another brand.",
            }
        )

    if shortener:
        add_risk(
            "url_shortener",
            "Known URL shortening service",
            f"'{hostname}' is a URL shortener that masks the true destination website until clicked.",
            "medium",
        )

    if tunnel_host:
        add_risk(
            "ephemeral_tunnel_host",
            "Temporary tunnel or dynamic DNS host",
            f"'{domain}' is an ephemeral tunnel or dynamic DNS domain commonly abused to host disposable phishing login pages with free HTTPS.",
            "high",
        )

    if shared_host and not tunnel_host:
        add_risk(
            "shared_hosting_domain",
            "Public shared-hosting or site-builder platform",
            f"'{hostname}' runs on a free/shared hosting platform where anyone can publish custom pages under a valid HTTPS certificate. Verify who owns this specific page.",
            "medium",
        )

    if path_lure:
        add_risk(
            "suspicious_path_lure",
            "Suspicious login-kit or executable path",
            path_lure + ".",
            "medium",
        )

    if nested_redirect:
        add_risk(
            "nested_redirect_url",
            "Embedded redirect URL in query or fragment",
            "The link embeds another http(s):// URL inside its parameters, a common open-redirect phishing technique.",
            "high",
        )

    if non_standard_port:
        add_risk(
            "non_standard_port",
            f"Unusual network port (:{parsed.port})",
            f"Legitimate websites use default ports (80/443). Port :{parsed.port} is often used by custom phishing panels or test servers.",
            "medium",
        )

    if punycode:
        add_risk(
            "punycode_hostname",
            "Punycode / internationalized domain encoding (xn--)",
            "The hostname uses Punycode ('xn--'), which can be used in homograph attacks to visually mimic trusted brands.",
            "high",
        )

    if at_symbol:
        in_authority = "@" in parsed.netloc
        detail = (
            "The '@' appears in the authority section before the hostname, causing browsers to ignore everything prior to '@' and connect to the host after it."
            if in_authority
            else "The URL contains an '@' symbol, which can confuse users about the destination address."
        )
        add_risk(
            "at_symbol",
            "'@' symbol detected in URL",
            detail,
            "high",
        )

    if encoded_info["is_excessive"]:
        add_risk(
            "encoded_characters",
            f"Heavy percent-encoding ({encoded_info['count']} encoded bytes)",
            "Multiple percent-encoded sequences (%XX) can be used to conceal suspicious text or paths from casual inspection.",
            "medium",
        )

    if hostname_patterns:
        add_risk(
            "suspicious_hostname_patterns",
            "Suspicious domain or hostname pattern",
            "; ".join(hostname_patterns) + ".",
            "medium",
        )

    if symbols and not (len(symbols) == 1 and at_symbol and symbols[0].startswith("@")):
        non_at_symbols = [s for s in symbols if not s.startswith("@")]
        if non_at_symbols:
            add_risk(
                "suspicious_symbols",
                "Unusual symbols or URL formatting",
                "Detected " + ", ".join(non_at_symbols) + ".",
                "low",
            )

    if not punycode and not at_symbol and not shortener:
        positive_indicators.append(
            {
                "id": "no_obfuscation_tricks",
                "title": "No Punycode, '@' masking, or shortener detected",
                "description": "The URL does not exhibit common destination-masking tricks such as xn-- homographs, '@' authority masking, or link shorteners.",
            }
        )

    brand = impersonated_brand(hostname, domain)
    if brand:
        add_risk(
            "brand_impersonation",
            f"Possible imitation of '{brand}'",
            f"The hostname uses the name '{brand}' but the real domain is '{domain}'.",
            "high",
        )
    for flag, title in (
        ("backslash", "Backslash used to disguise the destination"),
        ("unicode_host", "Non-English characters in the domain"),
        ("obfuscated_ip", "IP address written in a disguised form"),
    ):
        if flag in flags:
            add_risk(flag, title, title + ".", "high")

    risk_score = min(100, max(0, raw_score))
    risk_level = classify_risk(risk_score)
    recommendations = _build_recommendations(
        risk_level=risk_level,
        uses_https=https_enabled,
        has_ip=ip_based,
        is_shortener=shortener,
        has_punycode=punycode,
        has_at=at_symbol,
        keywords=keywords,
        subdomain_num=subdomain_num,
        is_tunnel=tunnel_host,
    )

    return {
        "original_url": redact_url(submitted_url),
        "hostname": hostname,
        "domain": domain,
        "is_https": https_enabled,
        "url_length": length_info["length"],
        "subdomain_count": subdomain_num,
        "is_ip_address": ip_based,
        "is_shortener": shortener,
        "is_punycode": punycode,
        "has_at_symbol": at_symbol,
        "encoded_char_count": encoded_info["count"],
        "suspicious_symbols": symbols,
        "suspicious_keywords": keywords,
        "suspicious_patterns": hostname_patterns,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "detected_indicators": detected_indicators,
        "positive_indicators": positive_indicators,
        "recommendations": recommendations,
        "disclaimer": LOW_RISK_DISCLAIMER,
        "scanned_at": datetime.now(timezone.utc),
    }
