"""Hindi (hi) and Marathi (mr) localization for PhishGuard analysis outputs."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

SUPPORTED_LANGUAGES = {"en", "hi", "mr"}

RISK_LEVEL_LABELS: dict[str, dict[str, str]] = {
    "en": {
        "LOW RISK": "LOW RISK",
        "MEDIUM RISK": "MEDIUM RISK",
        "HIGH RISK": "HIGH RISK",
    },
    "hi": {
        "LOW RISK": "कम जोखिम (LOW RISK)",
        "MEDIUM RISK": "मध्यम जोखिम (MEDIUM RISK)",
        "HIGH RISK": "उच्च जोखिम (HIGH RISK)",
    },
    "mr": {
        "LOW RISK": "कमी धोका (LOW RISK)",
        "MEDIUM RISK": "मध्यम धोका (MEDIUM RISK)",
        "HIGH RISK": "जास्त धोका (HIGH RISK)",
    },
}

DISCLAIMERS: dict[str, str] = {
    "hi": (
        "कम जोखिम स्कोर का मतलब यह नहीं है कि लिंक 100% सुरक्षित है। LinkSecure केवल URL के अक्षरों "
        "का स्थिर विश्लेषण करता है और वेबसाइट की लाइव सामग्री या डोमेन मालिक की पुष्टि नहीं करता।"
    ),
    "mr": (
        "कमी धोका गुण म्हणजे लिंक 100% सुरक्षित आहे असे नाही. LinkSecure फक्त URL रचनेचे स्थिर "
        "विश्लेषण करते आणि वेबसाइटची थेट सामग्री किंवा डोमेन मालकाची खात्री करू शकत नाही."
    ),
}

INDICATOR_TITLES: dict[str, dict[str, str]] = {
    "hi": {
        "http_usage": "असुरक्षित HTTP प्रोटोकॉल (HTTPS नहीं)",
        "ip_hostname": "डोमेन नाम के बजाय IP पता",
        "excessive_length": "असामान्य रूप से लंबा URL",
        "suspicious_keywords": "फ़िशिंग से जुड़े संदिग्ध शब्द",
        "excessive_subdomains": "कई सबडोमेन (नकली ब्रांड दिखाने की चाल)",
        "url_shortener": "ज्ञात URL शॉर्टनर सेवा",
        "punycode_hostname": "Punycode / अंतर्राष्ट्रीय डोमेन कोड (xn--)",
        "at_symbol": "URL में '@' चिह्न (असली गंतव्य छिपाने की चाल)",
        "encoded_characters": "अत्यधिक %XX एन्कोडिंग",
        "suspicious_hostname_patterns": "संदिग्ध डोमेन या होस्टनेम पैटर्न",
        "suspicious_symbols": "असामान्य चिह्न या URL प्रारूप",
        "brand_impersonation": "लोकप्रिय ब्रांड या बैंक की नकल की संभावना",
        "backslash": "बैकस्लैश (\\) से असली वेबसाइट छिपाने की कोशिश",
        "unicode_host": "डोमेन में गैर-अंग्रेज़ी अक्षर",
        "obfuscated_ip": "छिपे हुए रूप में लिखा गया IP पता",
        "ephemeral_tunnel_host": "अस्थायी टनल या डायनामिक DNS होस्ट (फ़िशिंग में अत्यधिक दुरुपयोग)",
        "shared_hosting_domain": "मुफ़्त या साझा होस्टिंग प्लेटफ़ॉर्म (मालिक की पुष्टि करें)",
        "suspicious_path_lure": "संदिग्ध लॉगिन फ़ाइल या इंस्टॉलर (.apk/.exe) पथ",
        "nested_redirect_url": "URL के अंदर छिपा रीडायरेक्ट लिंक (Open Redirect चाल)",
        "non_standard_port": "असामान्य नेटवर्क पोर्ट नंबर",
        "upi_scam_lure": "UPI विवरण में रिफंड / KYC / इनाम का झांसा",
        "upi_brand_impersonation": "UPI नाम में बैंक या संस्था की नकल",
        "upi_collect_or_mandate": "UPI कलेक्ट या मैंडेट भुगतान अनुरोध",
        "upi_prefilled_amount": "पहले से भरी हुई भुगतान राशि",
        "upi_invalid_vpa": "अमान्य या अधूरा UPI ID",
        "upi_unknown_handle": "अपरिचित UPI हैंडल",
        "qr_payment_caution": "QR कोड भुगतान लिंक से प्राप्त",
        "qr_hidden_destination": "QR कोड के पीछे छिपा URL",
        "msg_urgency_threat": "तुरंत खाता बंद होने की धमकी / जल्दबाज़ी",
        "msg_indian_kyc_govt_lure": "KYC / PAN / आधार / बिजली बिल से जुड़ा झांसा",
        "msg_credential_pin_request": "OTP, PIN या UPI PIN माँगने का संकेत",
        "msg_reward_refund_lure": "इनाम, लॉटरी, रिफंड या कैशबैक का लालच",
        "msg_apk_download": "संदिग्ध .APK ऐप डाउनलोड करने का झांसा",
    },
    "mr": {
        "http_usage": "असुरक्षित HTTP प्रोटोकॉल (HTTPS नाही)",
        "ip_hostname": "डोमेन नावाऐवजी थेट IP पत्ता",
        "excessive_length": "असामान्यपणे लांब URL",
        "suspicious_keywords": "फिशिंगशी संबंधित संशयास्पद शब्द",
        "excessive_subdomains": "अनेक सबडोमेन (ब्रँडची नक्कल करण्याची युक्ती)",
        "url_shortener": "ओळखला जाणारा URL शॉर्टनर",
        "punycode_hostname": "Punycode / आंतरराष्ट्रीय डोमेन कोड (xn--)",
        "at_symbol": "URL मध्ये '@' चिन्ह (खरा पत्ता लपवण्याची युक्ती)",
        "encoded_characters": "अतिरिक्त %XX एन्कोडिंग",
        "suspicious_hostname_patterns": "संशयास्पद डोमेन रचना",
        "suspicious_symbols": "असामान्य चिन्हे किंवा URL रचना",
        "brand_impersonation": "प्रसिद्ध बँक किंवा ब्रँडची नक्कल असण्याची शक्यता",
        "backslash": "बॅकस्लॅश (\\) वापरून खरा पत्ता लपवण्याचा प्रयत्न",
        "unicode_host": "डोमेनमध्ये बिगर-इंग्रजी अक्षरे",
        "obfuscated_ip": "लपवलेल्या स्वरूपातील IP पत्ता",
        "ephemeral_tunnel_host": "तात्पुरते टनेल किंवा डायनॅमिक DNS डोमेन (फिशिंगसाठी वापरले जाते)",
        "shared_hosting_domain": "मोफत किंवा शेअर्ड होस्टिंग प्लॅटफॉर्म (मालकाची खात्री करा)",
        "suspicious_path_lure": "संशयास्पद लॉगिन फाइल किंवा इन्स्टॉलर (.apk/.exe) मार्ग",
        "nested_redirect_url": "URL मध्ये लपवलेली रीडायरेक्ट लिंक (Open Redirect युक्ती)",
        "non_standard_port": "असामान्य नेटवर्क पोर्ट क्रमांक",
        "upi_scam_lure": "UPI तपशीलात रिफंड / KYC / बक्षिसाचे आमिष",
        "upi_brand_impersonation": "UPI नावात बँक किंवा संस्थेची नक्कल",
        "upi_collect_or_mandate": "UPI कलेक्ट किंवा मँडेट विनंती",
        "upi_prefilled_amount": "आधीच भरलेली पेमेंट रक्कम",
        "upi_invalid_vpa": "चुकीचा किंवा अपूर्ण UPI ID",
        "upi_unknown_handle": "अपरिचित UPI हँडल",
        "qr_payment_caution": "QR कोड पेमेंट लिंकमधून मिळालेले",
        "qr_hidden_destination": "QR कोडमागे लपवलेली URL",
        "msg_urgency_threat": "खाते बंद होण्याची भीती / घाईची धमकी",
        "msg_indian_kyc_govt_lure": "KYC / PAN / आधार / वीज बिलाचे आमिष",
        "msg_credential_pin_request": "OTP, PIN किंवा UPI PIN मागण्याचा प्रयत्न",
        "msg_reward_refund_lure": "बक्षीस, लॉटरी, रिफंड किंवा कॅशबॅकचे आमिष",
        "msg_apk_download": "संशयास्पद .APK अ‍ॅप डाउनलोड करण्याची विनंती",
    },
}

SUMMARY_RECOMMENDATIONS: dict[str, dict[str, list[str]]] = {
    "hi": {
        "HIGH RISK": [
            "इस लिंक पर पासवर्ड, OTP, बैंक विवरण या UPI PIN बिल्कुल न डालें।",
            "आधिकारिक ऐप या स्वयं टाइप की गई वेबसाइट का ही उपयोग करें।",
            "संदिग्ध लिंक या साइबर धोखाधड़ी की रिपोर्ट cybercrime.gov.in या 1930 पर करें।",
        ],
        "MEDIUM RISK": [
            "आगे बढ़ने से पहले भेजने वाले और मुख्य डोमेन नाम की सावधानी से जांच करें।",
            "केवल HTTPS दिखने का अर्थ यह नहीं है कि वेबसाइट असली है।",
        ],
        "LOW RISK": [
            "संरचना में कोई बड़ा खतरा नहीं दिखा, फिर भी डोमेन स्पेलिंग और भेजने वाले की पुष्टि करें।",
            "खातों की सुरक्षा के लिए पासवर्ड मैनेजर और MFA का उपयोग करें।",
        ],
    },
    "mr": {
        "HIGH RISK": [
            "या लिंकवर पासवर्ड, OTP, बँक तपशील किंवा UPI PIN अजिबात टाकू नका.",
            "नेहमी अधिकृत अ‍ॅप किंवा स्वतः टाइप केलेल्या वेबसाइटचाच वापर करा.",
            "संशयास्पद लिंक किंवा सायबर फसवणुकीची तक्रार cybercrime.gov.in किंवा 1930 वर करा.",
        ],
        "MEDIUM RISK": [
            "पुढे जाण्यापूर्वी पाठवणारा आणि मुख्य डोमेन नावाची काळजीपूर्वक तपासणी करा.",
            "फक्त HTTPS दिसणे म्हणजे वेबसाइट खरी आहे असे नाही.",
        ],
        "LOW RISK": [
            "URL रचनेत मोठा धोका आढळला नाही, तरीही डोमेनची खात्री करूनच पुढे जा.",
            "खात्याच्या सुरक्षेसाठी पासवर्ड मॅनेजर आणि MFA वापरा.",
        ],
    },
}


def localize_report(report: dict[str, Any], lang: str = "en") -> dict[str, Any]:
    """Return report enriched with localized labels/recommendations for en, hi, or mr."""
    code = (lang or "en").lower()
    if code not in SUPPORTED_LANGUAGES:
        code = "en"

    out = deepcopy(report)
    out["language"] = code
    risk_level = out.get("risk_level", "LOW RISK")
    out["risk_level_label"] = RISK_LEVEL_LABELS[code].get(risk_level, risk_level)

    if code == "en":
        return out

    titles = INDICATOR_TITLES.get(code, {})
    for key in ("detected_indicators", "message_indicators"):
        if key in out and isinstance(out[key], list):
            for ind in out[key]:
                ind_id = ind.get("id")
                if ind_id in titles:
                    ind["title"] = titles[ind_id]

    if "link_results" in out and isinstance(out["link_results"], list):
        for entry in out["link_results"]:
            if entry.get("report"):
                entry["report"] = localize_report(entry["report"], code)

    if code in DISCLAIMERS:
        out["disclaimer"] = DISCLAIMERS[code]

    localized_recs = SUMMARY_RECOMMENDATIONS.get(code, {}).get(risk_level)
    if localized_recs:
        out["recommendations"] = localized_recs

    return out
