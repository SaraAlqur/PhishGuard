
import re
import ipaddress
from urllib.parse import urlparse, unquote


def analyze_url(url):
    url = str(url).strip()

    if not url:
        raise ValueError("URL cannot be empty.")

    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    if parsed.scheme not in ("http", "https") or not hostname:
        raise ValueError("Invalid HTTP or HTTPS URL.")

    score = 0
    indicators = []

    def add_indicator(description, weight):
        nonlocal score
        score += weight
        indicators.append({
            "indicator": description,
            "weight": weight
        })

    # Rule 1: Unencrypted HTTP
    if parsed.scheme == "http":
        add_indicator("Uses HTTP instead of HTTPS", 15)

    # Rule 2: IP address instead of domain
    is_ip = False

    try:
        ipaddress.ip_address(hostname)
        is_ip = True
        add_indicator("Uses an IP address instead of a domain", 25)
    except ValueError:
        pass

    # Rule 3: Excessive URL length
    if len(url) > 75:
        add_indicator("Unusually long URL", 10)

    # Rule 4: Suspicious keywords
    keywords = [
        "login", "verify", "secure", "update",
        "password", "account", "confirm",
        "banking", "wallet", "signin"
    ]

    decoded_url = unquote(url).lower()

    found_keywords = [
        word for word in keywords
        if word in decoded_url
    ]

    if found_keywords:
        add_indicator(
            "Suspicious keywords: " + ", ".join(found_keywords),
            min(len(found_keywords) * 5, 20)
        )

    # Rule 5: Excessive subdomains
    if not is_ip and hostname.count(".") >= 3:
        add_indicator("Excessive subdomains", 15)

    # Rule 6: User information in URL
    if parsed.username is not None:
        add_indicator("Contains misleading user information", 20)

    # Rule 7: URL shortening services
    shorteners = [
        "bit.ly", "tinyurl.com", "t.co",
        "is.gd", "ow.ly", "cutt.ly"
    ]

    if hostname.lower() in shorteners:
        add_indicator("Uses a URL shortening service", 15)

    # Rule 8: Hyphens in hostname
    if "-" in hostname:
        add_indicator("Contains hyphens in hostname", 10)

    # Rule 9: Encoded characters
    if re.search(r"%[0-9a-fA-F]{2}", url):
        add_indicator("Contains URL-encoded characters", 10)

    # Rule 10: Punycode domain
    if any(part.startswith("xn--")
           for part in hostname.lower().split(".")):
        add_indicator("Contains a Punycode domain", 20)

    # Limit the risk score to 100
    score = min(score, 100)

    # Risk classification
    if score >= 50:
        risk_level = "High Risk"
        prediction = "Phishing"
    elif score >= 25:
        risk_level = "Medium Risk"
        prediction = "Phishing"
    else:
        risk_level = "Low Risk"
        prediction = "Legitimate"

    return {
        "url": url,
        "hostname": hostname,
        "risk_score": score,
        "risk_level": risk_level,
        "prediction": prediction,
        "indicators": indicators
    }


# Standalone testing
if __name__ == "__main__":
    test_urls = [
        "https://www.google.com",
        "https://www.microsoft.com",
        "http://192.0.2.10/secure/login/verify",
        "http://secure-bank-login.example.com/verify",
        "https://bit.ly/example"
    ]

    for url in test_urls:
        result = analyze_url(url)

        print("=" * 60)
        print("URL:", result["url"])
        print("Risk Score:", result["risk_score"], "/ 100")
        print("Risk Level:", result["risk_level"])
        print("Prediction:", result["prediction"])
        print("Detected Indicators:")

        if result["indicators"]:
            for item in result["indicators"]:
                print(
                    "-", item["indicator"],
                    "(+" + str(item["weight"]) + ")"
                )
        else:
            print("- No suspicious indicators detected.")
