import email
import re
import hashlib
from email import policy
from typing import Dict, Any

URL_REGEX = re.compile(r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+')

def parse_eml(file_bytes: bytes) -> Dict[str, Any]:
    msg = email.message_from_bytes(file_bytes, policy=policy.default)

    headers = {
        "From": str(msg.get("From", "")),
        "Return-Path": str(msg.get("Return-Path", "")),
        "Authentication-Results": str(msg.get("Authentication-Results", "Not Found"))
    }

    auth_results = headers["Authentication-Results"].lower()
    validation = {
        "spf": "pass" if "spf=pass" in auth_results else "fail/none",
        "dkim": "pass" if "dkim=pass" in auth_results else "fail/none",
        "dmarc": "pass" if "dmarc=pass" in auth_results else "fail/none"
    }

    body = ""
    attachments = []

    for part in msg.walk():
        content_type = part.get_content_type()
        content_disposition = str(part.get("Content-Disposition"))

        if content_type == "text/plain" and "attachment" not in content_disposition:
            try:
                body += part.get_content()
            except Exception:
                pass
                
        elif "attachment" in content_disposition or part.get_filename():
            filename = part.get_filename()
            payload = part.get_payload(decode=True)
            if payload and filename:
                file_hash = hashlib.sha256(payload).hexdigest()
                attachments.append({
                    "filename": filename,
                    "sha256": file_hash
                })

    urls = list(set(URL_REGEX.findall(body)))

    return {
        "headers": headers,
        "validation": validation,
        "urls": urls,
        "attachments": attachments
    }
