from fastapi import FastAPI, UploadFile, File, HTTPException
import asyncio
from email_parser import parse_eml
from vt_client import check_hash, check_url

app = FastAPI(title="Phishing Triage API", version="1.0.0")

@app.post("/api/v1/analyze")
async def analyze_email(file: UploadFile = File(...)):
    if not file.filename.endswith('.eml'):
        raise HTTPException(status_code=400, detail="Unsupported file format. Please upload .eml")

    try:
        content = await file.read()
        parsed_data = parse_eml(content)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to parse EML: {str(e)}")

    url_tasks = [check_url(u) for u in parsed_data["urls"]]
    hash_tasks = [check_hash(a["sha256"]) for a in parsed_data["attachments"]]

    url_results = await asyncio.gather(*url_tasks)
    hash_results = await asyncio.gather(*hash_tasks)

    vt_urls = [{"url": u, "vt_result": r} for u, r in zip(parsed_data["urls"], url_results)]
    vt_attachments = [
        {"filename": a["filename"], "sha256": a["sha256"], "vt_result": r} 
        for a, r in zip(parsed_data["attachments"], hash_results)
    ]

    return {
        "status": "success",
        "data": {
            "metadata": parsed_data["headers"],
            "authentication": parsed_data["validation"],
            "indicators": {
                "urls": vt_urls,
                "attachments": vt_attachments
            }
        }
    }
