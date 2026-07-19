import httpx
import base64
from config import VT_API_KEY

HEADERS = {"x-apikey": VT_API_KEY}

async def check_hash(file_hash: str) -> dict:
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    async with httpx.AsyncClient() as client:
        try:
            resp = await client.get(url, headers=HEADERS, timeout=10.0)
            if resp.status_code == 200:
                stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return {"status": "success", "malicious": stats.get("malicious", 0), "undetected": stats.get("undetected", 0)}
            elif resp.status_code == 404:
                return {"status": "not_found", "message": "Hash not found in VT database"}
            else:
                return {"status": "error", "message": f"HTTP {resp.status_code}"}
        except Exception as e:
            return {"status": "error", "message": str(e)}

async def check_url(target_url: str) -> dict:
    # VT API v3 mengharuskan URL di-encode base64 tanpa padding '='
    url_id = base64.urlsafe_b64encode(target_url.encode()).decode().strip("=")
    url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    
    async with httpx.AsyncClient() as client:
        try:
            resp = await client.get(url, headers=HEADERS, timeout=10.0)
            if resp.status_code == 200:
                stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return {"status": "success", "malicious": stats.get("malicious", 0), "undetected": stats.get("undetected", 0)}
            elif resp.status_code == 404:
                return {"status": "not_found", "message": "URL not analyzed by VT yet"}
            else:
                return {"status": "error", "message": f"HTTP {resp.status_code}"}
        except Exception as e:
            return {"status": "error", "message": str(e)}
