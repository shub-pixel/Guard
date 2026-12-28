"""Unit tests for PhishGuard static URL analysis engine."""

from __future__ import annotations

import pytest

from app.services.url_analyzer import (
    LOW_RISK_DISCLAIMER,
    analyze_encoded_characters,
    analyze_url,
    analyze_url_length,
    classify_risk,
    count_subdomains,
    detect_at_symbol,
    detect_punycode,
    detect_suspicious_hostname_patterns,
    detect_suspicious_keywords,
    detect_suspicious_symbols,
    detect_url_shortener,
    extract_domain,
    extract_hostname,
    is_https,
    is_ip_address,
    validate_url,
)


def test_valid_https_url_low_risk():
    url = "https://www.example.com/documentation"
    report = analyze_url(url)

    assert report["original_url"] == url
    assert report["hostname"] == "www.example.com"
    assert report["domain"] == "example.com"
    assert report["is_https"] is True
    assert report["subdomain_count"] == 1
    assert report["risk_score"] == 0
    assert report["risk_level"] == "LOW RISK"
    assert report["detected_indicators"] == []
    assert len(report["positive_indicators"]) >= 3
    assert report["disclaimer"] == LOW_RISK_DISCLAIMER


def test_valid_http_url_adds_http_indicator():
    url = "http://example.org/portal"
    report = analyze_url(url)

    assert report["is_https"] is False
    assert report["risk_score"] == 10
    assert report["risk_level"] == "LOW RISK"
    indicator_ids = {item["id"] for item in report["detected_indicators"]}
    assert "http_usage" in indicator_ids


def test_ip_based_url_detection_and_scoring():
    url = "http://192.0.2.45:8080/portal"
    report = analyze_url(url)

    assert report["is_ip_address"] is True
    assert report["hostname"] == "192.0.2.45"
    assert is_ip_address("2001:db8::1") is True
    assert report["risk_score"] >= 35  # HTTP (10) + IP (25)
    assert report["risk_level"] == "MEDIUM RISK"
    indicator_ids = {item["id"] for item in report["detected_indicators"]}
    assert {"http_usage", "ip_hostname"}.issubset(indicator_ids)


def test_long_url_detection():
    long_path = "a" * 90
    url = f"https://example.test/session/{long_path}"
    length_info = analyze_url_length(url)
    report = analyze_url(url)

    assert length_info["is_excessive"] is True
    assert report["url_length"] == len(url)
    indicator_ids = {item["id"] for item in report["detected_indicators"]}
    assert "excessive_length" in indicator_ids


def test_at_symbol_detection():
    url = "http://trusted.example.com@phish-portal.test/signin"
    assert detect_at_symbol(url) is True
    report = analyze_url(url)

    assert report["has_at_symbol"] is True
    assert report["hostname"] == "phish-portal.test"
    indicator_ids = {item["id"] for item in report["detected_indicators"]}
    assert "at_symbol" in indicator_ids
    assert report["risk_score"] >= 30


def test_suspicious_keywords_detection_not_duplicated():
    url = "https://example.test/login/verify/secure/account/password/update"
    keywords = detect_suspicious_keywords(url)
    assert "login" in keywords
    assert "verify" in keywords
    assert "secure" in keywords

    report = analyze_url(url)
    keyword_indicators = [i for i in report["detected_indicators"] if i["id"] == "suspicious_keywords"]
    assert len(keyword_indicators) == 1
    assert keyword_indicators[0]["weight"] == 10


def test_multiple_subdomains_detection():
    url = "http://login.security.verify.account.example.test/portal"
    hostname = extract_hostname(url)
    assert count_subdomains(hostname) == 4
    assert extract_domain(hostname) == "example.test"

    report = analyze_url(url)
    assert report["subdomain_count"] == 4
    indicator_ids = {item["id"] for item in report["detected_indicators"]}
    assert "excessive_subdomains" in indicator_ids


def test_punycode_and_shortener_and_encoding_and_patterns():
    puny_url = "http://xn--pple-43d.test/login%20verify%20account%20now"
    assert detect_punycode(extract_hostname(puny_url)) is True
    encoded = analyze_encoded_characters(puny_url)
    assert encoded["count"] == 3
    assert encoded["is_excessive"] is True

    report = analyze_url(puny_url)
    indicator_ids = {item["id"] for item in report["detected_indicators"]}
    assert {"http_usage", "punycode_hostname", "encoded_characters", "suspicious_keywords"}.issubset(
        indicator_ids
    )
    assert report["risk_score"] >= 50

    assert detect_url_shortener("bit.ly") is True
    assert detect_url_shortener("www.tinyurl.com") is True
    assert detect_url_shortener("example.com") is False

    patterns = detect_suspicious_hostname_patterns("secure-login-verify-portal.xyz")
    assert len(patterns) >= 2


def test_high_risk_combined_url_capped_at_100():
    url = (
        "http://bank.example.com@login.verify.secure.account.xn--pple-43d.xyz/"
        "auth//confirm?token=%20%21%22%23&pad=" + ("x" * 80)
    )
    report = analyze_url(url)
    assert 60 <= report["risk_score"] <= 100
    assert report["risk_level"] == "HIGH RISK"
    assert classify_risk(0) == "LOW RISK"
    assert classify_risk(29) == "LOW RISK"
    assert classify_risk(30) == "MEDIUM RISK"
    assert classify_risk(59) == "MEDIUM RISK"
    assert classify_risk(60) == "HIGH RISK"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "not-a-valid-url",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "http://",
        "https://localhost",
        "http://bad host.test",
        "https://-invalid.test",
        "https://123.456",
        "https://example.com:abc/login",
        "https://example.com:99999/login",
        "https://example.test/" + ("a" * 2100),
    ],
)
def test_malformed_and_empty_inputs_rejected(bad_url: str):
    valid, error = validate_url(bad_url)
    assert valid is False
    assert error is not None

    with pytest.raises(ValueError):
        analyze_url(bad_url)


def test_helper_functions_basic():
    assert is_https("HTTPS://EXAMPLE.COM") is True
    assert is_https("http://example.com") is False
    assert extract_domain("portal.bank.co.uk") == "bank.co.uk"
    symbols = detect_suspicious_symbols("http://a-b-c-d.test//path?x=1?y=2")
    assert any("//" in s for s in symbols)


def test_hardening_backslash_typosquatting_and_indian_brands():
    backslash_report = analyze_url(r"http://evil.com\@google.com")
    assert backslash_report["hostname"] == "evil.com"
    assert backslash_report["domain"] == "evil.com"
    assert backslash_report["risk_level"] == "HIGH RISK"
    assert {"backslash", "at_symbol"}.issubset(
        {i["id"] for i in backslash_report["detected_indicators"]}
    )

    typo_report = analyze_url("https://virusotal.com")
    assert typo_report["risk_score"] == 30
    assert typo_report["risk_level"] == "MEDIUM RISK"
    assert any(i["id"] == "brand_impersonation" for i in typo_report["detected_indicators"])

    indian_phish = analyze_url("https://sbi-kyc.example.com/login")
    assert any(i["id"] == "brand_impersonation" for i in indian_phish["detected_indicators"])

    official_sbi = analyze_url("https://sbi.co.in")
    assert official_sbi["risk_score"] == 0
    assert official_sbi["risk_level"] == "LOW RISK"


def test_ephemeral_tunnel_phishing_detection():
    cf_tunnel = analyze_url("https://relates-limited-glance-warning.trycloudflare.com/login.html")
    assert cf_tunnel["risk_score"] >= 60
    assert cf_tunnel["risk_level"] == "HIGH RISK"
    assert any(i["id"] == "ephemeral_tunnel_host" for i in cf_tunnel["detected_indicators"])

    ngrok_tunnel = analyze_url("https://demo.ngrok-free.app/")
    assert ngrok_tunnel["risk_score"] >= 35
    assert ngrok_tunnel["risk_level"] == "MEDIUM RISK"

    shared_phish = analyze_url("https://sbi-kyc.firebaseapp.com/login.html")
    assert shared_phish["risk_score"] >= 60
    assert shared_phish["risk_level"] == "HIGH RISK"

    pages_phish = analyze_url("https://secure-account-verify.pages.dev/signin.php")
    assert pages_phish["risk_score"] >= 30
    assert pages_phish["risk_level"] in {"MEDIUM RISK", "HIGH RISK"}

    # Clean portfolio on shared hosting remains LOW RISK
    clean_portfolio = analyze_url("https://alice.github.io/portfolio")
    assert clean_portfolio["risk_level"] == "LOW RISK"


def test_joined_brands_homoglyphs_redirects_and_ports():
    joined = analyze_url("https://paypalverify.com/account")
    assert joined["risk_score"] >= 30
    assert any(i["id"] == "brand_impersonation" for i in joined["detected_indicators"])

    homoglyph = analyze_url("https://vvhatsapp-support.com")
    assert any(i["id"] == "brand_impersonation" for i in homoglyph["detected_indicators"])

    leetspeak = analyze_url("https://payp4l.com")
    assert any(i["id"] == "brand_impersonation" for i in leetspeak["detected_indicators"])

    redirect_url = analyze_url("https://example.com/out?next=https%3A%2F%2Fevil.xyz/login")
    assert any(i["id"] == "nested_redirect_url" for i in redirect_url["detected_indicators"])
    assert redirect_url["risk_score"] >= 30

    weird_port = analyze_url("https://example.com:8443/signin")
    assert any(i["id"] == "non_standard_port" for i in weird_port["detected_indicators"])

    # Common word containing 'apple' must not false-positive as brand impersonation
    clean_fruit = analyze_url("https://pineapple.com/recipes")
    assert clean_fruit["risk_score"] == 0
    assert clean_fruit["risk_level"] == "LOW RISK"




