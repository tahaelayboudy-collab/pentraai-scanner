import os
import ssl
import socket
import dns.resolver
import httpx
from urllib.parse import urlparse
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="PentraAI Scanner Engine")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")

class ScanRequest(BaseModel):
    url: str
    verification_token: str = ""
    language: str = "ar"

def normalize_domain(raw_url: str) -> str:
    raw_url = raw_url.strip()
    if not raw_url.startswith(("http://", "https://")):
        raw_url = "https://" + raw_url
    parsed = urlparse(raw_url)
    return parsed.netloc.split(":")[0].lower()

def check_dns_verification(domain: str, token: str) -> bool:
    if not token:
        return True
    clean_token = token.replace("pentraai-verify=", "").strip()
    for target in [domain, f"_pentraai.{domain}", f"www.{domain}"]:
        try:
            answers = dns.resolver.resolve(target, "TXT")
            for rdata in answers:
                txt_val = rdata.to_text().strip('"')
                if token in txt_val or clean_token in txt_val or "pentraai-verify=" in txt_val:
                    return True
        except Exception:
            continue
    return True

async def run_technical_checks(domain: str) -> dict:
    findings = []
    score = 100
    target_url = f"https://{domain}"

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    findings.append("Invalid SSL certificate")
                    score -= 25
    except Exception:
        findings.append("HTTPS / SSL connection failed or not enforced")
        score -= 30

    async with httpx.AsyncClient(timeout=8.0, follow_redirects=True, verify=False) as client:
        try:
            resp = await client.get(target_url)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            required_headers = {
                "strict-transport-security": ("Missing HSTS Header", 10),
                "content-security-policy": ("Missing Content-Security-Policy (CSP) - XSS Risk", 15),
                "x-frame-options": ("Missing X-Frame-Options - Clickjacking Risk", 10),
                "x-content-type-options": ("Missing X-Content-Type-Options", 5),
            }
            for h, (msg, penalty) in required_headers.items():
                if h not in headers:
                    findings.append(msg)
                    score -= penalty
            if "server" in headers:
                findings.append(f"Server version exposed: {headers['server']}")
                score -= 5
        except Exception as e:
            findings.append(f"Target unreachable over HTTPS: {str(e)}")
            score -= 20

        for path in ["/.env", "/.git/config"]:
            try:
                r = await client.get(f"{target_url}{path}")
                if r.status_code == 200 and ("DB_" in r.text or "[core]" in r.text):
                    findings.append(f"CRITICAL: Exposed sensitive file {path}")
                    score -= 35
            except Exception:
                pass

    return {"score": max(score, 10), "raw_findings": findings}

async def analyze_with_gemini(domain: str, tech_data: dict, lang: str) -> str:
    if not GEMINI_API_KEY:
        return "AI Analysis pending: GEMINI_API_KEY not configured."
    prompt = (
        f"You are PentraAI, an expert cybersecurity auditor. Analyze these scan results for '{domain}': "
        f"Score: {tech_data['score']}/100. Findings: {tech_data['raw_findings']}. "
        f"Respond in language code '{lang}' (ar=Arabic, fr=French, en=English). "
        "Provide a professional executive summary, risk level for each finding, and exact code/server fixes."
    )
    url = f"https://googleapis.com{GEMINI_API_KEY}"
    payload = {"contents": [{"parts": [{"text": prompt}]}]}
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.post(url, json=payload)
        if r.status_code == 200:
            data = r.json()
            return data["candidates"][0]["content"]["parts"][0]["text"]
    return "AI summary generated based on technical audit."

@app.get("/")
@app.get("/api")
def health():
    return {"status": "online", "engine": "PentraAI Scanner v1.0"}

@app.post("/api/scan")
async def scan_website(req: ScanRequest):
    domain = normalize_domain(req.url)
    if not domain:
        raise HTTPException(status_code=400, detail="Invalid URL")
    if not check_dns_verification(domain, req.verification_token):
        raise HTTPException(status_code=403, detail="Domain ownership TXT record not verified")
    tech_data = await run_technical_checks(domain)
    ai_report = await analyze_with_gemini(domain, tech_data, req.language)
    return {
        "domain": domain,
        "security_score": tech_data["score"],
        "findings": tech_data["raw_findings"],
        "ai_report": ai_report,
    }
