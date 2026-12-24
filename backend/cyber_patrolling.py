import csv
import io
import re
from typing import Iterable

import pandas as pd


MAX_INTAKE_BYTES = 10 * 1024 * 1024
FORMULA_PREFIXES = ("=", "+", "-")

URL_RE = re.compile(r"https?://[^\s<>,;]+|(?:www\.[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[^\s<>,;]*)?)", re.I)
DOMAIN_RE = re.compile(r"(?<![@\w])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}\b")
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s\-]?)?(?:\(?[6-9]\d{2}\)?[\s\-]?\d{6,7}|\b[6-9]\d{9}\b)(?!\w)")
UPI_RE = re.compile(r"\b[A-Za-z0-9._-]{2,256}@[A-Za-z][A-Za-z0-9.-]{1,30}\b", re.I)
TELEGRAM_RE = re.compile(r"(?:https?://(?:t\.me|telegram\.me)/|@)([A-Za-z0-9_]{5,32})", re.I)
WHATSAPP_RE = re.compile(r"(?:https?://)?(?:wa\.me/|api\.whatsapp\.com/send\?phone=|chat\.whatsapp\.com/)([A-Za-z0-9+/=-]{5,64})", re.I)


def _has_formula(value: object) -> bool:
    return isinstance(value, str) and value.strip().startswith(FORMULA_PREFIXES)


def neutralize_formula(value: object) -> object:
    if isinstance(value, str) and value.strip().startswith(FORMULA_PREFIXES):
        return "'" + value
    return value


def parse_intake_file(filename: str, content: bytes) -> tuple[list[dict], list[dict]]:
    if len(content) > MAX_INTAKE_BYTES:
        raise ValueError("Intake file exceeds the 10 MB size limit.")

    lower_name = filename.lower()
    if lower_name.endswith(".csv"):
        try:
            text = content.decode("utf-8-sig", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("CSV must be valid UTF-8 (UTF-8 or UTF-8 with BOM).") from exc
        reader = csv.DictReader(io.StringIO(text, newline=""))
        if not reader.fieldnames:
            raise ValueError("CSV is missing a header row.")
        rows = []
        rejection_rows = []
        for row_number, row in enumerate(reader, start=2):
            formula_cells = [key for key, value in row.items() if _has_formula(value)]
            if formula_cells:
                rejection_rows.append({
                    "row_number": row_number,
                    "reason": "Formula injection detected in: " + ", ".join(formula_cells),
                    "raw_preview": neutralize_formula(str(row)[:500]),
                })
                continue
            cleaned = {str(key).strip(): neutralize_formula(value) for key, value in row.items() if key is not None}
            rows.append(cleaned)
        return rows, rejection_rows

    if lower_name.endswith(".xlsx"):
        try:
            from openpyxl import load_workbook

            workbook = load_workbook(io.BytesIO(content), data_only=False, read_only=True)
            sheet = workbook.active
            rows_iter = sheet.iter_rows(values_only=True)
            headers = next(rows_iter, None)
            if not headers:
                raise ValueError("XLSX is missing a header row.")
            headers = [str(value).strip() if value is not None else "" for value in headers]
            if any(not header for header in headers):
                raise ValueError("XLSX contains one or more blank header names.")

            rows = []
            rejection_rows = []
            for row_number, values in enumerate(rows_iter, start=2):
                if not any(value is not None for value in values):
                    continue
                padded = list(values) + [None] * max(0, len(headers) - len(values))
                formula_cells = [
                    headers[index]
                    for index, value in enumerate(padded[:len(headers)])
                    if _has_formula(value)
                ]
                if formula_cells:
                    rejection_rows.append({
                        "row_number": row_number,
                        "reason": "Formula injection detected in: " + ", ".join(formula_cells),
                        "raw_preview": str(dict(zip(headers, padded[:len(headers)])))[:500],
                    })
                    continue
                rows.append({
                    header: neutralize_formula(padded[index])
                    for index, header in enumerate(headers)
                })
            workbook.close()
            return rows, rejection_rows
        except ImportError as exc:
            raise ValueError("XLSX support requires openpyxl.") from exc
        except (pd.errors.EmptyDataError, ValueError, TypeError) as exc:
            if isinstance(exc, ValueError) and str(exc):
                raise
            raise ValueError("Malformed XLSX intake file.") from exc
        except Exception as exc:
            raise ValueError("Malformed XLSX intake file.") from exc

    raise ValueError("Unsupported file type. Upload a .csv or .xlsx file.")


def normalize_ioc(ioc_type: str, value: str) -> str:
    value = value.strip().lower()
    if ioc_type == "domain":
        value = re.sub(r"^https?://", "", value)
        value = value.split("/", 1)[0].strip(".")
    elif ioc_type == "phone":
        value = re.sub(r"\D", "", value)
    elif ioc_type == "email":
        value = value.strip()
    elif ioc_type == "upi":
        value = value.strip()
    elif ioc_type in {"telegram_handle", "whatsapp_handle"}:
        value = value.lstrip("@").lower()
    elif ioc_type == "url":
        value = value.rstrip("/")
    return value


def extract_iocs(row: dict) -> dict:
    text_parts = []
    for key, value in row.items():
        if value is not None:
            text_parts.append(f"{key}: {value}")
    combined = "\n".join(text_parts)

    urls = []
    for match in URL_RE.findall(combined):
        candidate = match if match.lower().startswith(("http://", "https://")) else "https://" + match
        urls.append(normalize_ioc("url", candidate))

    domains = []
    for match in DOMAIN_RE.findall(combined):
        domain = normalize_ioc("domain", match)
        domains.append(domain)

    emails = [normalize_ioc("email", item) for item in EMAIL_RE.findall(combined)]
    phones = [normalize_ioc("phone", item) for item in PHONE_RE.findall(combined)]
    email_values = [normalize_ioc("email", item) for item in EMAIL_RE.findall(combined)]
    upis = [
        normalize_ioc("upi", item)
        for item in UPI_RE.findall(combined)
        if normalize_ioc("upi", item) not in email_values
    ]

    email_domains = {email.split("@", 1)[1] for email in email_values if "@" in email}
    telegram = [
        normalize_ioc("telegram_handle", item)
        for item in TELEGRAM_RE.findall(combined)
        if item.lower() not in {domain.split(".", 1)[0] for domain in email_domains}
    ]
    whatsapp = [normalize_ioc("whatsapp_handle", item) for item in WHATSAPP_RE.findall(combined)]

    lower = combined.lower()
    payment_flags = sorted({
        flag
        for flag, terms in {
            "upi": ("upi",),
            "bank_transfer": ("bank", "transfer", "neft", "imps"),
            "payment_request": ("payment", "pay", "qr code", "collect request"),
        }.items()
        if upis or any(term in lower for term in terms)
    })

    def unique(items: Iterable[str]) -> list[str]:
        return list(dict.fromkeys(item for item in items if item))

    return {
        "urls": unique(urls),
        "domains": unique(domains),
        "social_handles": {
            "telegram": unique(telegram),
            "whatsapp": unique(whatsapp),
        },
        "emails": unique(emails),
        "phones": unique(phones),
        "upi": unique(upis),
        "payment_flags": payment_flags,
    }
