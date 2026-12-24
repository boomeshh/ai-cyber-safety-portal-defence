import io
import os
import sys

import pandas as pd

# SYNTHETIC DATA ONLY: reserved example domains and intentionally non-real sample identifiers.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from cyber_patrolling import extract_iocs, parse_intake_file


csv_content = (
    "description,url,email,phone,telegram,whatsapp,upi,payment_note\n"
    "Synthetic NCRP alert,https://smoke.example/login,smoke@example.com,9876543210,"
    "@smoke_alert,https://wa.me/000000000000,smoke@upi,UPI collect request\n"
).encode("utf-8")

frame = pd.DataFrame([{
    "description": "Synthetic XLSX alert",
    "url": "https://xlsx-smoke.example/path",
    "email": "xlsx@example.com",
    "phone": "0000000000",
    "telegram": "t.me/xlsx_smoke",
    "whatsapp": "https://wa.me/000000000000",
    "upi": "xlsx@upi",
    "payment_note": "bank transfer",
}])
workbook = io.BytesIO()
with pd.ExcelWriter(workbook, engine="openpyxl") as writer:
    frame.to_excel(writer, index=False)

for filename, content in (
    ("smoke.csv", csv_content),
    ("smoke.xlsx", workbook.getvalue()),
):
    rows, rejected = parse_intake_file(filename, content)
    iocs = [extract_iocs(row) for row in rows]
    print(
        f"{filename}: rows={len(rows)} rejected={len(rejected)} "
        f"ioc_rows={len(iocs)} payment_flags={sorted({flag for item in iocs for flag in item['payment_flags']})}"
    )
