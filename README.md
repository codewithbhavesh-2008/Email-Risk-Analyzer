[Uploading readme_md.md…]()
# Email Risk Analyzer

A rule-based Python tool that scans emails for common phishing indicators, extracts and inspects embedded URLs using regular expressions, calculates a risk score, and explains why each email was flagged.

## Project Files

* `Email Risk Analyzer.py` — Main Python script that parses emails, scores risk indicators, and prints the analysis report and results table.
* `emails.csv` — 10 fictional sample emails (5 safe, 5 suspicious) using placeholder domains (`example.com`, `example.org`, `example.net`) with no real personal data.
* `README.md` — Project documentation, scoring rules, evaluation table, and false-alarm analysis.

## How to Run

1. Clone this repository:
   ```bash
   git clone https://github.com/<your-username>/email-risk-analyzer.git
   cd email-risk-analyzer
   ```
2. Run the analyzer (requires Python 3.8+, standard library only):
   ```bash
   python "Email Risk Analyzer.py"
   ```

## Detection Rules & Scoring

Each email is evaluated across five categories. Points are summed to assign a final risk label:

| Rule Category | Trigger Condition | Points |
| :--- | :--- | :---: |
| **Urgent Language** | Contains high-pressure phrases (e.g., `"immediately"`, `"account suspended"`, `"final notice"`, `"urgent"`) | +2 |
| **Sensitive Data Requests** | Asks for passwords, OTPs, bank account numbers, or credit card details | +3 |
| **Shortened Links** | Regex-extracted URL uses a link shortener (`bit.ly`, `tinyurl.com`, `t.co`, etc.) | +3 |
| **Raw IP Links** | Regex-extracted URL points directly to an IPv4 address (e.g., `http://192.168.45.12/verify`) | +4 |
| **Brand Impersonation** | Sender domain or link hostname uses typosquatting/lookalike characters (e.g., `paypa1.com`, `micros0ft`, `amaz0n`) | +4 (link) / +3 (sender) |
| **Attachments** | High-risk executable/script/HTML attachment (`.html`, `.exe`, `.zip`, etc.) vs. standard attachment (`.pdf`) | +3 (risky) / +1 (standard) |

### Risk Thresholds
* **Low Risk:** `0 – 2` points
* **Medium Risk:** `3 – 5` points
* **High Risk:** `6+` points

## Evaluation Results (10 Sample Emails)

| ID | Subject | Score | Expected | Predicted | Match? | Reasons |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| E01 | Updated Holiday Schedule | 1 | Low | Low | Yes | Contains attachment (holiday_schedule.pdf) |
| E02 | Your Monthly Invoice #4092 | 0 | Low | Low | Yes | No phishing indicators detected |
| E03 | Lunch next Tuesday? | 0 | Low | Low | Yes | No phishing indicators detected |
| E04 | Issue #142: Python Regex Tips | 0 | Low | Low | Yes | No phishing indicators detected |
| E05 | Urgent: Server Maintenance Tonight | 2 | Low | Low | Yes | Urgent language used: immediately, urgent |
| E06 | Account Suspended - Immediate Action Required | 12 | High | High | Yes | Urgent language used: immediately, account suspended, suspended, action required; Requests sensitive data: password; Lookalike domain 'paypa1.com' imitates 'paypal.com'; Sender domain 'paypa1-support.example.com' imitates 'paypal.com' |
| E07 | Unusual Wire Transfer Detected | 9 | High | High | Yes | Urgent language used: blocked; Requests sensitive data: otp, bank account; Link uses raw IP address (http://192.168.45.12/verify) |
| E08 | Final Notice: Package Undeliverable | 8 | High | High | Yes | Urgent language used: final notice; Requests sensitive data: credit card; Shortened URL (bit.ly) hides destination |
| E09 | Password Expiration Warning | 11 | High | High | Yes | Urgent language used: expires in; Requests sensitive data: password; Sender domain 'micros0ft-auth.example.com' imitates 'microsoft.com'; Risky attachment type (password_reset.html) |
| E10 | Claim Your Gift Card Voucher | 7 | Medium | High | **No** | Lookalike domain 'amaz0n.com' imitates 'amazon.com'; Sender domain 'amaz0n-deals.example.com' imitates 'amazon.com' |

## False Alarm & Threshold Analysis

1. **Over-Scoring Mismatch (`E10` — Expected `Medium`, Predicted `High`):**
   * **What happened:** `E10` is a promotional gift-card scam that did not ask for credentials or use urgent threats, so it was expected to score `Medium`. However, because both the sender address (`amaz0n-deals.example.com`) and the body link (`amaz0n.com`) triggered the brand-impersonation rule separately (+3 and +4), the combined score reached `7` (`High`).
   * **Fix:** Deduplicate brand-impersonation penalties per brand so the same spoofed brand in both the header and body does not double-count.
2. **Borderline False Alarm (`E05` — Legitimate Internal IT Notice):**
   * **What happened:** `E05` is a legitimate internal IT reminder (`it-alerts@acme-corp.example.com`), yet it received `2` points because it contained the words `"Urgent"` and `"immediately"`. If an IT admin also attached a PDF instruction guide (+1), a legitimate internal email would cross into `Medium` risk.
   * **Fix:** Allowlist verified internal sender domains (`@acme-corp.example.com`) or reduce the weight of urgency keywords when no external links or credential requests are present.
