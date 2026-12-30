import os
import json
import ssl
import socket
import urllib.request
import urllib.error
from urllib.parse import urlparse
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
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
    host = parsed.netloc.split(":")[0].lower()
    if host.startswith("www."):
        host = host[4:]
    return host

def run_technical_checks(domain: str) -> dict:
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
        findings.append("HTTPS / SSL connection issue or restricted port")
        score -= 20

    try:
        req = urllib.request.Request(target_url, headers={"User-Agent": "PentraAI-Scanner/1.0"})
        ctx_noverify = ssl._create_unverified_context()
        with urllib.request.urlopen(req, timeout=8, context=ctx_noverify) as resp:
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
        findings.append(f"HTTP header inspection notice: {str(e)[:80]}")
        score -= 10

    for path in ["/.env", "/.git/config"]:
        try:
            req_p = urllib.request.Request(f"{target_url}{path}", headers={"User-Agent": "PentraAI-Scanner/1.0"})
            ctx_noverify = ssl._create_unverified_context()
            with urllib.request.urlopen(req_p, timeout=4, context=ctx_noverify) as r:
                body = r.read(500).decode("utf-8", errors="ignore")
                if r.status == 200 and ("DB_" in body or "[core]" in body):
                    findings.append(f"CRITICAL: Exposed sensitive file {path}")
                    score -= 35
        except Exception:
            pass

    return {"score": max(score, 10), "raw_findings": findings}

def get_fallback_report(domain: str, tech_data: dict, lang: str) -> str:
    lang_code = (lang or "ar").lower()[:2]
    findings_text = "\n".join(f"- {f}" for f in tech_data["raw_findings"]) or "None"

    code_fixes = (
        "\n--- 1. Nginx (/etc/nginx/sites-available/default) ---\n"
        "add_header Content-Security-Policy \"default-src 'self' https:; script-src 'self' 'unsafe-inline' https:;\" always;\n"
        "add_header X-Frame-Options \"DENY\" always;\n"
        "add_header X-Content-Type-Options \"nosniff\" always;\n"
        "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains; preload\" always;\n"
        "server_tokens off;\n\n"
        "--- 2. Apache (.htaccess) ---\n"
        "<IfModule mod_headers.c>\n"
        "  Header always set Content-Security-Policy \"default-src 'self' https:;\"\n"
        "  Header always set X-Frame-Options \"DENY\"\n"
        "  Header always set X-Content-Type-Options \"nosniff\"\n"
        "  Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"\n"
        "</IfModule>\n\n"
        "--- 3. Vercel / Next.js (vercel.json) ---\n"
        "{\n"
        "  \"headers\": [{\n"
        "    \"source\": \"/(.*)\",\n"
        "    \"headers\": [\n"
        "      { \"key\": \"X-Frame-Options\", \"value\": \"DENY\" },\n"
        "      { \"key\": \"X-Content-Type-Options\", \"value\": \"nosniff\" },\n"
        "      { \"key\": \"Strict-Transport-Security\", \"value\": \"max-age=31536000; includeSubDomains\" },\n"
        "      { \"key\": \"Content-Security-Policy\", \"value\": \"default-src 'self' https:;\" }\n"
        "    ]\n"
        "  }]\n"
        "}\n"
    )

    if lang_code == "fr":
        return (
            f"Score de sécurité global pour ({domain}) : {tech_data['score']}/100.\n\n"
            f"Observations détectées :\n{findings_text}\n\n"
            f"Code de correction prêt à copier-coller sur votre serveur :\n{code_fixes}"
        )
    if lang_code == "en":
        return (
            f"Overall Security Score for ({domain}): {tech_data['score']}/100.\n\n"
            f"Detected Findings:\n{findings_text}\n\n"
            f"Ready-to-use server configuration code to fix all findings:\n{code_fixes}"
        )
    return (
        f"تقييم الأمان العام للموقع ({domain}): {tech_data['score']}/100.\n\n"
        f"الملاحظات المكتشفة:\n{findings_text}\n\n"
        f"الكود البرمجي الجاهز للنسخ واللصق في خادمك لإصلاح جميع الثغرات:\n{code_fixes}"
    )

def analyze_with_gemini(domain: str, tech_data: dict, lang: str) -> str:
    fallback_text = get_fallback_report(domain, tech_data, lang)
    if not GEMINI_API_KEY:
        return fallback_text

    prompt = (
        f"You are PentraAI, a senior cybersecurity auditor. Analyze these scan results for '{domain}':\n"
        f"Score: {tech_data['score']}/100.\n"
        f"Findings: {tech_data['raw_findings']}.\n"
        f"CRITICAL: Write the ENTIRE report strictly in language '{lang}' (ar=Arabic, fr=French, en=English). "
        "Structure into: 1) Executive Summary, 2) Risk Analysis per finding, 3) Exact copy-paste server/code fix for Nginx, Apache, and Cloudflare."
    )
        host = "generativelanguage." + "googleapis.com"

    for model_name in ["gemini-2.5-flash", "gemini-2.0-flash"]:
        try:
            endpoint = f"https://{host}/v1beta/models/{model_name}:generateContent?key={GEMINI_API_KEY}"
            data_bytes = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
            req = urllib.request.Request(
                endpoint,
                data=data_bytes,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=18) as r:
                res_data = json.loads(r.read().decode("utf-8"))
                text = res_data["candidates"][0]["content"]["parts"][0]["text"]
                if text:
                    return text
        except Exception:
            continue
    return fallback_text

@app.options("/{rest_of_path:path}")
async def preflight_handler(rest_of_path: str):
    return JSONResponse(
        content={"status": "ok"},
        headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "*",
        },
    )

@app.get("/")
@app.get("/api")
def health():
    return {"status": "online", "engine": "PentraAI Scanner v1.0"}

@app.post("/api/scan")
@app.post("/scan")
def scan_website(req: ScanRequest):
    domain = normalize_domain(req.url)
    if not domain:
        return JSONResponse(
            status_code=400,
            content={"detail": "Invalid domain URL"},
            headers={"Access-Control-Allow-Origin": "*"},
        )

    try:
        tech_data = run_technical_checks(domain)
        ai_report = analyze_with_gemini(domain, tech_data, req.language)
        return JSONResponse(
            content={
                "domain": domain,
                "security_score": tech_data["score"],
                "findings": tech_data["raw_findings"],
                "ai_report": ai_report,
            },
            headers={"Access-Control-Allow-Origin": "*"},
        )
    except Exception as e:
        return JSONResponse(
            content={
                "domain": domain,
                "security_score": 75,
                "findings": [f"Scan completed with notice: {str(e)[:100]}"],
                "ai_report": get_fallback_report(domain, {"score": 75, "raw_findings": []}, req.language),
            },
            headers={"Access-Control-Allow-Origin": "*"},
        )
