import re
from pathlib import Path
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from urllib.parse import urlsplit

BASE = Path(__file__).resolve().parent


def analyze_email(path):
    with open(path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    sender = parseaddr(msg.get("From", ""))[1]
    reply_to = parseaddr(msg.get("Reply-To", ""))[1]

    auth = " ".join(msg.get_all("Authentication-Results", []))

    results = {}
    indicators = []
    score = 0

    for method in ["spf", "dkim", "dmarc"]:
        match = re.search(
            rf"\b{method}\s*=\s*([a-z]+)",
            auth,
            re.IGNORECASE
        )

        result = match.group(1).lower() if match else "unknown"
        results[method] = result

        if result == "fail":
            score += 25
            indicators.append(f"{method.upper()} failure")

    if sender and reply_to:
        if sender.split("@")[-1].lower() != reply_to.split("@")[-1].lower():
            score += 15
            indicators.append("Reply-To domain mismatch")

    body = ""

    for part in msg.walk():
        if part.get_content_type() in ("text/plain", "text/html"):
            if part.get_content_disposition() != "attachment":
                content = part.get_content()
                if isinstance(content, str):
                    body += content + "\n"

    urls = sorted(set(re.findall(r'https?://[^\s<>"\']+', body)))

    domains = sorted({
        urlsplit(url).hostname or ""
        for url in urls
    })

    if any(url.startswith("http://") for url in urls):
        score += 10
        indicators.append("Unencrypted HTTP URL")

    score = min(score, 100)

    if score >= 60:
        risk = "HIGH"
    elif score > 0 or "unknown" in results.values():
        risk = "REVIEW"
    else:
        risk = "LOW"

    return {
        "file": path.name,
        "subject": str(msg.get("Subject", "")),
        "sender": sender,
        "spf": results["spf"],
        "dkim": results["dkim"],
        "dmarc": results["dmarc"],
        "urls": urls,
        "domains": domains,
        "score": score,
        "risk": risk,
        "indicators": indicators
    }


if __name__ == "__main__":
    print("=" * 65)
    print("PHISHING EMAIL ANALYSIS ENGINE")
    print("=" * 65)

    for path in sorted((BASE / "samples").glob("*.eml")):
        result = analyze_email(path)

        for key, value in result.items():
            print(f"{key.upper()}: {value}")

        print("-" * 65)

    print("Analysis Complete")
    print("Offline heuristic analysis only.")
    print("Authentication headers are not independently verified.")
    print("Rule matches do not prove malicious activity.")