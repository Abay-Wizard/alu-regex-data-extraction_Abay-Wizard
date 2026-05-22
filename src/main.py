import re
import json
import sys
import os

HOSTILE_PATTERNS = [
    re.compile(r"(?i)'\s*OR\s*'1'\s*=\s*'1"),
    re.compile(r"(?i)'\s*;\s*DROP\s+TABLE"),
    re.compile(r"(?i)<script[\s>]"),
    re.compile(r"(?i)on\w+\s*=\s*[\"']?\s*\w+\("),
    re.compile(r"(?i)javascript\s*:"),
    re.compile(r"(?i)\bexec\s*\(|\beval\s*\("),
    re.compile(r"(?i)--\s*$"),
]


def is_hostile(text: str) -> bool:
    for pattern in HOSTILE_PATTERNS:
        if pattern.search(text):
            return True
    return False


def sanitize_lines(raw_text: str) -> tuple[list[str], list[str]]:
    safe = []
    quarantined = []
    for line in raw_text.splitlines():
        if is_hostile(line):
            quarantined.append(line.strip())
        else:
            safe.append(line)
    return safe, quarantined


def mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    if len(local) <= 1:
        return f"*@{domain}"
    return f"{local[0]}***@{domain}"


def mask_card(card: str) -> str:
    digits = re.sub(r"\D", "", card)
    if len(digits) < 4:
        return "****"
    return f"**** **** **** {digits[-4:]}"


REGEX_EMAIL_GENERAL = re.compile(
    r"(?<!['\"><\w])([\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+\.[a-zA-Z]{2,10})(?!['\"><\w])"
)

ALU_DOMAINS = {
    "staff":  re.compile(r"^[\w.\-]+@alueducation\.com$", re.IGNORECASE),
    "alumni": re.compile(r"^[\w.\-]+@alumni\.alueducation\.com$", re.IGNORECASE),
    "si":     re.compile(r"^[\w.\-]+@si\.alueducation\.com$", re.IGNORECASE),
}


def classify_alu_email(email: str) -> str | None:
    for category, pattern in ALU_DOMAINS.items():
        if pattern.match(email):
            return category
    return None


REGEX_URL = re.compile(
    r"\b(https?://)([\w\-]+\.)+[a-zA-Z]{2,10}(/[\w\-./?%&=#~@:,+]*)?\b"
)

REGEX_PHONE = re.compile(
    r"(?<!\d)((?:\+\d{1,3}[\s\-.]?)?(?:\(\d{1,4}\)[\s\-.]?)?\d{1,4}[\s\-.]\d{1,4}[\s\-.]?\d{1,9})(?!\d)"
)

PHONE_BLACKLIST = re.compile(r"^[+\s\-.()\d]*0{7,}[+\s\-.()\d]*$")


def is_valid_phone(phone: str) -> bool:
    digits = re.sub(r"\D", "", phone)
    if len(digits) < 7 or len(digits) > 15:
        return False
    if PHONE_BLACKLIST.match(phone.strip()):
        return False
    return True


REGEX_CARD = re.compile(
    r"(?<!\d)(\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4}|\d{4}[\s\-]\d{6}[\s\-]\d{5})(?!\d)"
)


def luhn_check(card: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", card)]
    if len(digits) < 13:
        return False
    for i in range(len(digits) - 2, -1, -2):
        digits[i] *= 2
        if digits[i] > 9:
            digits[i] -= 9
    return sum(digits) % 10 == 0


REGEX_TIME_12H = re.compile(r"\b(1[0-2]|0?[1-9]):([0-5]\d)\s*(AM|PM|am|pm)\b")

REGEX_TIME_24H = re.compile(r"\b([01]\d|2[0-3]):([0-5]\d)\b")

REGEX_HTML_TAG = re.compile(
    r"<(/?)([a-zA-Z][a-zA-Z0-9]*)(?:\s+[\w\-:]+(?:=(?:\"[^\"]*\"|'[^']*'|[^\s>]+))?)*\s*(/?)>"
)

HTML_TAG_BLACKLIST = {"script", "iframe", "object", "embed", "form", "meta"}


def is_safe_html_tag(tag_name: str) -> bool:
    return tag_name.lower() not in HTML_TAG_BLACKLIST


REGEX_HASHTAG = re.compile(r"(?<!\w)#([a-zA-Z]\w{0,99})")

REGEX_CURRENCY = re.compile(
    r"(?:CAD\s)?([\$\u20ac\u00a3\u00a5])\s?(\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?)"
)


def extract_all(text: str) -> dict:
    safe_lines, quarantined = sanitize_lines(text)
    safe_text = "\n".join(safe_lines)

    results = {
        "emails": {
            "all_valid": [],
            "alu_staff": [],
            "alu_alumni": [],
            "alu_si": [],
            "external": [],
        },
        "urls": [],
        "phone_numbers": [],
        "credit_cards": [],
        "times": {
            "12_hour": [],
            "24_hour": [],
        },
        "html_tags": [],
        "hashtags": [],
        "currency_amounts": [],
        "security": {
            "quarantined_lines": quarantined,
            "quarantine_count": len(quarantined),
        },
    }

    seen_emails = set()
    for match in REGEX_EMAIL_GENERAL.finditer(safe_text):
        email = match.group(1).strip()
        email_lower = email.lower()
        if email_lower in seen_emails:
            continue
        seen_emails.add(email_lower)
        masked = mask_email(email)
        results["emails"]["all_valid"].append(masked)
        category = classify_alu_email(email)
        if category == "staff":
            results["emails"]["alu_staff"].append(masked)
        elif category == "alumni":
            results["emails"]["alu_alumni"].append(masked)
        elif category == "si":
            results["emails"]["alu_si"].append(masked)
        else:
            results["emails"]["external"].append(masked)

    seen_urls = set()
    for match in REGEX_URL.finditer(safe_text):
        url = match.group(0).strip()
        if url not in seen_urls:
            seen_urls.add(url)
            results["urls"].append(url)

    seen_phones = set()
    for match in REGEX_PHONE.finditer(safe_text):
        phone = match.group(0).strip()
        if phone in seen_phones:
            continue
        seen_phones.add(phone)
        if is_valid_phone(phone):
            results["phone_numbers"].append(phone)

    seen_cards = set()
    for match in REGEX_CARD.finditer(safe_text):
        raw_card = match.group(0).strip()
        if raw_card in seen_cards:
            continue
        seen_cards.add(raw_card)
        if luhn_check(raw_card):
            results["credit_cards"].append(mask_card(raw_card))

    seen_12h = set()
    for match in REGEX_TIME_12H.finditer(safe_text):
        t = match.group(0).strip()
        if t not in seen_12h:
            seen_12h.add(t)
            results["times"]["12_hour"].append(t)

    seen_24h = set()
    for match in REGEX_TIME_24H.finditer(safe_text):
        t = match.group(0).strip()
        already_12h = any(t in t12 for t12 in results["times"]["12_hour"])
        if t not in seen_24h and not already_12h:
            seen_24h.add(t)
            results["times"]["24_hour"].append(t)

    seen_tags = set()
    for match in REGEX_HTML_TAG.finditer(safe_text):
        full_tag = match.group(0).strip()
        tag_name = match.group(2)
        if full_tag in seen_tags:
            continue
        seen_tags.add(full_tag)
        if is_safe_html_tag(tag_name):
            results["html_tags"].append(full_tag)

    seen_tags_ht = set()
    for match in REGEX_HASHTAG.finditer(safe_text):
        ht = f"#{match.group(1)}"
        if ht not in seen_tags_ht:
            seen_tags_ht.add(ht)
            results["hashtags"].append(ht)

    seen_amounts = set()
    for match in REGEX_CURRENCY.finditer(safe_text):
        symbol = match.group(1)
        amount = match.group(2)
        formatted = f"{symbol}{amount}"
        if formatted not in seen_amounts:
            seen_amounts.add(formatted)
            results["currency_amounts"].append(formatted)

    return results


def main():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    input_path = os.path.join(base_dir, "input", "raw-text.txt")
    output_path = os.path.join(base_dir, "output", "sample-output.json")

    os.makedirs(os.path.join(base_dir, "output"), exist_ok=True)

    try:
        with open(input_path, "r", encoding="utf-8") as f:
            raw_text = f.read()
    except FileNotFoundError:
        print(f"[ERROR] Input file not found: {input_path}", file=sys.stderr)
        sys.exit(1)

    print("[*] Running extraction on raw text...")
    data = extract_all(raw_text)

    print(f"\n{'='*55}")
    print(" EXTRACTION RESULTS")
    print(f"{'='*55}")
    print(f"  Emails found       : {len(data['emails']['all_valid'])}")
    print(f"    ALU Staff        : {len(data['emails']['alu_staff'])}")
    print(f"    ALU Alumni       : {len(data['emails']['alu_alumni'])}")
    print(f"    ALU SI           : {len(data['emails']['alu_si'])}")
    print(f"    External         : {len(data['emails']['external'])}")
    print(f"  URLs found         : {len(data['urls'])}")
    print(f"  Phone numbers      : {len(data['phone_numbers'])}")
    print(f"  Credit cards       : {len(data['credit_cards'])}")
    print(f"  Times (12h)        : {len(data['times']['12_hour'])}")
    print(f"  Times (24h)        : {len(data['times']['24_hour'])}")
    print(f"  HTML tags          : {len(data['html_tags'])}")
    print(f"  Hashtags           : {len(data['hashtags'])}")
    print(f"  Currency amounts   : {len(data['currency_amounts'])}")
    print('-'*55)
    print(f"  [SECURITY] Quarantined lines: {data['security']['quarantine_count']}")
    print(f"{'='*55}\n")

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    print(f"[OK] Results written to: {output_path}")


if __name__ == "__main__":
    main()