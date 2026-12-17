"""Builds synthetic DMARC reports. Run it to write sample files for trying out the app:

uv run python tests/make_reports.py <output folder>
"""

import gzip
import io
import sys
import time
import zipfile
from email.message import EmailMessage
from pathlib import Path
from xml.sax.saxutils import escape

DAY = 86400
GOOGLE_IP = "209.85.220.41"
OTHER_IP = "203.0.113.50"


def record(
    ip=GOOGLE_IP, count=1, spf="pass", dkim="pass", disposition="none", domain="example.com"
):
    return f"""<record><row><source_ip>{ip}</source_ip><count>{count}</count>
    <policy_evaluated><disposition>{disposition}</disposition><dkim>{dkim}</dkim><spf>{spf}</spf>
    </policy_evaluated></row><identifiers><header_from>{domain}</header_from></identifiers>
    <auth_results><dkim><domain>{domain}</domain><result>{dkim}</result><selector>s1</selector></dkim>
    <spf><domain>{domain}</domain><result>{spf}</result></spf></auth_results></record>"""


def xml(records, *, begin, end=None, org="google.com", report_id="r1", domain="example.com"):
    end = end or begin + DAY - 1
    return f"""<?xml version="1.0" encoding="UTF-8"?><feedback><report_metadata>
    <org_name>{escape(org)}</org_name><email>noreply@{domain}</email>
    <report_id>{report_id}</report_id>
    <date_range><begin>{begin}</begin><end>{end}</end></date_range></report_metadata>
    <policy_published><domain>{domain}</domain><adkim>r</adkim><aspf>r</aspf><p>quarantine</p>
    <sp>quarantine</sp><pct>100</pct></policy_published>{"".join(records)}</feedback>""".encode()


def zipped(content):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("report.xml", content)
    return buffer.getvalue()


def mail(attachment=None, filename="google.com!example.com!1!2.xml.gz", subject=None):
    message = EmailMessage()
    message["From"] = "noreply-dmarc-support@google.com"
    message["To"] = "dmarc@example.com"
    message["Date"] = "Tue, 15 Dec 2026 10:00:00 +0000"
    message["Subject"] = subject or "Report domain: example.com Submitter: google.com"
    message.set_content("See attached.")
    if attachment is not None:
        subtype = "zip" if filename.endswith("zip") else "gzip"
        message.add_attachment(
            attachment, maintype="application", subtype=subtype, filename=filename
        )
    return message.as_bytes()


def report_mail(records=None, **options):
    return mail(gzip.compress(xml(records or [record()], **options)))


def write_samples(folder):
    today = int(time.time()) // DAY * DAY
    folder.mkdir(parents=True, exist_ok=True)
    for age in range(1, 29):
        records = [
            record(count=12 + age * 7 % 9),
            record(ip="198.2.180.10", count=3 + age % 4, spf="fail"),
        ]
        if age % 5 == 0:
            records.append(
                record(ip=OTHER_IP, count=14, spf="fail", dkim="fail", disposition="reject")
            )
        if age in (2, 3):
            records.append(record(count=2, spf="fail", dkim="fail", disposition="quarantine"))
        content = report_mail(records, begin=today - age * DAY, report_id=f"sample-{age}")
        (folder / f"sample-{age:02}.eml").write_bytes(content)


if __name__ == "__main__":
    write_samples(Path(sys.argv[1]))
