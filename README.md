# ALU Regex Data Extraction & Secure Validation

A Python program that extracts eight types of structured data from raw,
production-style text and validates each match against both format rules
and security checks.

---

## Project Structure

```
alu-regex-data-extraction/
├── input/
│   └── raw-text.txt        # Realistic, messy helpdesk log used as input
├── src/
│   └── main.py             # All extraction, validation, and security logic
├── output/
│   └── sample-output.json  # Example results produced from the sample input
└── README.md
```

---

## Data Types Extracted

| # | Type              | Notes                                              |
|---|-------------------|----------------------------------------------------|
| 1 | **Email**         | General + ALU staff / alumni / SI classification   |
| 2 | **URL**           | HTTP/HTTPS only; rejects `javascript:` URIs        |
| 3 | **Phone number**  | International and local formats; Luhn-style checks |
| 4 | **Credit card**   | 16-digit and 15-digit (Amex); Luhn validated       |
| 5 | **Time**          | 12-hour (AM/PM) and 24-hour formats                |
| 6 | **HTML tags**     | Opening, closing, self-closing; blocks unsafe tags |
| 7 | **Hashtag**       | Twitter/Instagram style (#Word)                    |
| 8 | **Currency**      | $, €, £, ¥, CAD $                                 |

---

## ALU Email Validation

Three categories of ALU addresses are validated with strict domain matching:

| Category | Domain                        |
|----------|-------------------------------|
| Staff    | `@alueducation.com`           |
| Alumni   | `@alumni.alueducation.com`    |
| SI       | `@si.alueducation.com`        |

---

## Security Measures

The program treats **all input as untrusted** by default.

**Before any pattern runs**, every line is scanned for hostile content:

- SQL injection fragments (`' OR '1'='1`, `; DROP TABLE`)
- XSS payloads (`<script>`, inline `onX=` event handlers)
- Dangerous URI schemes (`javascript:`)
- Code injection expressions (`eval(`, `exec(`)

Lines matching any hostile pattern are **quarantined** — they are never
passed to the extraction regexes. Their count and content are reported
separately in the output under `security.quarantined_lines`.

**Sensitive data is masked before output:**

- Email local parts are reduced to first character + `***`
  (e.g. `kwame.asante@alumni.alueducation.com` → `k***@alumni.alueducation.com`)
- Credit card numbers show only the last 4 digits
  (e.g. `4111 1111 1111 1111` → `**** **** **** 1111`)

**Credit card numbers are Luhn-validated.** Random digit strings and
known test numbers that fail the Luhn check are silently discarded.

---

## How to Run

**Requirements:** Python 3.10+ (uses `str | None` union type hint syntax)

```bash
# From the project root directory:
python3 src/main.py
```

The script reads from `input/raw-text.txt` and writes results to
`output/sample-output.json`. A summary is also printed to the console.

---

## Output Format

Results are written as JSON with the following top-level keys:

```json
{
  "emails": {
    "all_valid": [...],
    "alu_staff": [...],
    "alu_alumni": [...],
    "alu_si": [...],
    "external": [...]
  },
  "urls": [...],
  "phone_numbers": [...],
  "credit_cards": [...],
  "times": {
    "12_hour": [...],
    "24_hour": [...]
  },
  "html_tags": [...],
  "hashtags": [...],
  "currency_amounts": [...],
  "security": {
    "quarantined_lines": [...],
    "quarantine_count": 0
  }
}
```

---

## Design Notes

- **No external libraries** are used — only Python's built-in `re` and `json`.
- The input file uses realistic formatting: mixed line endings, multi-ticket
  helpdesk logs, forwarded email threads, automated alerts, and spam samples.
- Edge cases tested include: partial card numbers, all-zero phone numbers,
  dates that visually resemble phone numbers, and HTML with attribute values.