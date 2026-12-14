import csv
import io
import os
import re
from urllib.parse import urlparse

SAMPLE_CSV_DATA = "\n".join([
    "id,expected_label,sender,subject,body,attachment",
    (
        "E01,Low,hr@acme-corp.example.com,Updated Holiday Schedule,"
        '"Hi team, please review the attached office holiday calendar'
        ' for next year.",holiday_schedule.pdf'
    ),
    (
        "E02,Low,billing@cloudhost.example.org,Your Monthly Invoice #4092,"
        "Thank you for your business. Your receipt for $19.00 is ready "
        "in your dashboard at https://cloudhost.example.org/billing.,"
    ),
    (
        "E03,Low,alex.rivera@partner.example.net,Lunch next Tuesday?,"
        "Hey! Are you free around 12:30 PM next Tuesday to catch up on "
        "the Q3 roadmap?,"
    ),
    (
        "E04,Low,newsletter@devweekly.example.com,"
        "Issue #142: Python Regex Tips,"
        "Welcome to this week's digest. Read the full article at "
        "https://devweekly.example.com/posts/regex-tips.,"
    ),
    (
        "E05,Low,it-alerts@acme-corp.example.com,"
        "Urgent: Server Maintenance Tonight,"
        "Reminder: Restart your workstation immediately at 6 PM so we can "
        "apply critical security patches.,"
    ),
    (
        "E06,High,security@paypa1-support.example.com,"
        "Account Suspended - Immediate Action Required,"
        "Your account has been suspended due to unusual login activity. "
        "Verify your password immediately at http://paypa1.com/login "
        "to restore access.,"
    ),
    (
        "E07,High,alerts@bank-verify.example.net,"
        "Unusual Wire Transfer Detected,"
        '"We blocked a $2,450 transfer. Reply with your OTP and bank '
        "account number or click http://192.168.45.12/verify to "
        'cancel.",'
    ),
    (
        "E08,High,delivery@express-parcel.example.org,"
        "Final Notice: Package Undeliverable,"
        "Your parcel is on hold. Confirm your shipping address and "
        "credit card details via https://bit.ly/3xFakeLink "
        "before midnight.,"
    ),
    (
        "E09,High,admin@micros0ft-auth.example.com,"
        "Password Expiration Warning,"
        "Your corporate password expires in 2 hours. Open the attached "
        "form to keep your current password.,password_reset.html"
    ),
    (
        "E10,Medium,support@amaz0n-deals.example.com,"
        "Claim Your Gift Card Voucher,"
        "Congratulations! You have been selected for a $100 voucher. "
        "Click http://amaz0n.com/claim to redeem today.,"
    ),
])

URGENT_WORDS = [
    "immediately",
    "account suspended",
    "suspended",
    "urgent",
    "final notice",
    "expires in",
    "action required",
    "blocked",
    "unauthorized",
]

SENSITIVE_REQUESTS = [
    "password",
    "otp",
    "one-time password",
    "bank account",
    "bank details",
    "credit card",
    "verify your account",
    "ssn",
]

SHORTENED_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "rb.gy",
}

IMPERSONATED_BRANDS = {
    "paypa1.com": "paypal.com",
    "paypa1-support.example.com": "paypal.com",
    "micros0ft-auth.example.com": "microsoft.com",
    "micros0ft.com": "microsoft.com",
    "amaz0n.com": "amazon.com",
    "amaz0n-deals.example.com": "amazon.com",
    "g00gle.com": "google.com",
    "app1e.com": "apple.com",
}

RISKY_EXTENSIONS = (
    ".exe", ".scr", ".bat", ".html", ".htm", ".js", ".zip", ".vbs"
)

URL_REGEX = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
IP_REGEX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def analyze_links(text):
    score = 0
    reasons = []
    urls = URL_REGEX.findall(text)

    for url in urls:
        cleaned_url = url.rstrip(".,;:!?")
        parsed = urlparse(cleaned_url)
        host = (parsed.hostname or "").lower()

        if not host:
            continue

        if host in SHORTENED_DOMAINS:
            score += 3
            msg = "Shortened URL (" + host + ") hides destination"
            reasons.append(msg)

        if IP_REGEX.match(host):
            score += 4
            msg = "Link uses raw IP address (" + cleaned_url + ")"
            reasons.append(msg)

        for fake_domain, real_brand in IMPERSONATED_BRANDS.items():
            if host == fake_domain or host.endswith("." + fake_domain):
                score += 4
                msg = (
                    "Lookalike domain '" + host
                    + "' imitates '" + real_brand + "'"
                )
                reasons.append(msg)

    return score, reasons


def analyze_sender(sender):
    score = 0
    reasons = []
    if "@" in sender:
        sender_domain = sender.split("@")[-1].lower().strip()
        for fake_domain, real_brand in IMPERSONATED_BRANDS.items():
            if sender_domain == fake_domain:
                score += 3
                msg = (
                    "Sender domain '" + sender_domain
                    + "' imitates '" + real_brand + "'"
                )
                reasons.append(msg)
    return score, reasons


def analyze_email(row):
    score = 0
    reasons = []

    subject = row.get("subject", "")
    body = row.get("body", "")
    sender = row.get("sender", "")
    attachment = (row.get("attachment") or "").strip()
    full_text = subject + " " + body
    lower_text = full_text.lower()

    matched_urgent = [w for w in URGENT_WORDS if w in lower_text]
    if matched_urgent:
        score += 2
        msg = "Urgent language used: " + ", ".join(matched_urgent)
        reasons.append(msg)

    matched_sensitive = [s for s in SENSITIVE_REQUESTS if s in lower_text]
    if matched_sensitive:
        score += 3
        msg = "Requests sensitive data: " + ", ".join(matched_sensitive)
        reasons.append(msg)

    link_score, link_reasons = analyze_links(full_text)
    score += link_score
    reasons.extend(link_reasons)

    sender_score, sender_reasons = analyze_sender(sender)
    score += sender_score
    reasons.extend(sender_reasons)

    if attachment:
        if attachment.lower().endswith(RISKY_EXTENSIONS):
            score += 3
            msg = "Risky attachment type (" + attachment + ")"
            reasons.append(msg)
        else:
            score += 1
            msg = "Contains attachment (" + attachment + ")"
            reasons.append(msg)

    if score >= 6:
        label = "High"
    elif score >= 3:
        label = "Medium"
    else:
        label = "Low"

    if not reasons:
        reasons.append("No phishing indicators detected")

    return {
        "id": row.get("id", ""),
        "subject": subject,
        "expected": row.get("expected_label", ""),
        "predicted": label,
        "score": score,
        "reasons": reasons,
    }


def main():
    csv_filename = "emails.csv"
    if not os.path.exists(csv_filename):
        with open(csv_filename, mode="w", encoding="utf-8", newline="") as f:
            f.write(SAMPLE_CSV_DATA + "\n")

    results = []
    with open(csv_filename, mode="r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            results.append(analyze_email(row))

    print("=" * 75)
    print("EMAIL RISK ANALYZER REPORT")
    print("=" * 75)
    for r in results:
        match_status = (
            "MATCH" if r["expected"] == r["predicted"] else "MISMATCH"
        )
        print("[" + r["id"] + "] " + r["subject"])
        print(
            "  Score:", r["score"],
            "| Label:", r["predicted"],
            "(Expected:", r["expected"] + ") ->", match_status
        )
        print("  Reasons:")
        for reason in r["reasons"]:
            print("    -", reason)
        print("-" * 75)

    print("\nMARKDOWN RESULTS TABLE:\n")
    print("| ID | Subject | Score | Expected | Predicted | Match? | Reasons |")
    print("|---|---|---|---|---|---|---|")
    for r in results:
        match_str = (
            "Yes" if r["expected"] == r["predicted"] else "**No**"
        )
        reasons_str = "; ".join(r["reasons"])
        row_cells = [
            r["id"],
            r["subject"],
            str(r["score"]),
            r["expected"],
            r["predicted"],
            match_str,
            reasons_str,
        ]
        print("| " + " | ".join(row_cells) + " |")


if __name__ == "__main__":
    main()
