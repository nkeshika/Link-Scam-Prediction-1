import re
from urllib.parse import unquote
import joblib
import requests
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="AI Phishing Link & Scam Shield")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

model = joblib.load("model.joblib")

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy"}
URGENCY_WORDS = ["kyc", "suspended", "blocked", "expire", "otp", "prize", "refund", "customs"]


class ScanRequest(BaseModel):
    text: str


def clean_url(url: str) -> str:
    url = unquote(url.strip()).lower()
    url = re.sub(r"^https?://", "", url)
    url = re.sub(r"^www\.", "", url)
    return url.rstrip("/")


def unmask_url(url: str) -> tuple[str, bool]:
    full = url if url.startswith(("http://", "https://")) else "http://" + url
    shortened = any(s in full.lower() for s in SHORTENERS)
    try:
        r = requests.head(full, allow_redirects=True, timeout=4)
        return r.url, (shortened or r.url.rstrip("/") != full.rstrip("/"))
    except Exception:
        return full, shortened


@app.get("/")
def health():
    return {"status": "ok"}


@app.post("/predict")
def predict(req: ScanRequest):
    match = re.search(r"(https?://[^\s]+|www\.[^\s]+|[a-zA-Z0-9-]+\.[a-zA-Z]{2,}(?:/[^\s]*)?)", req.text)
    if not match:
        raise HTTPException(status_code=400, detail="No URL found in your message.")

    raw_url = match.group(0)
    final_url, redirected = unmask_url(raw_url)
    prob = float(model.predict_proba([clean_url(final_url)])[0][1])

    flags = []
    if redirected:
        flags.append(f"Hidden redirect: {raw_url} -> {final_url}")
    if any(w in req.text.lower() for w in URGENCY_WORDS):
        flags.append("Urgency or financial bait words detected")
    if final_url.startswith("http://"):
        flags.append("Insecure HTTP link (no HTTPS)")

    risk = min(99.9, round((prob + (0.15 if redirected and prob > 0.35 else 0.0)) * 100, 1))
    is_scam = risk >= 50.0

    return {
        "unmasked_url": final_url,
        "risk_percent": risk,
        "verdict": "HIGH-RISK PHISHING TRAP" if is_scam else "SAFE LINK",
        "flags": flags,
        "advice": (
            "DO NOT open this link, enter any OTP/password, or approve any payment."
            if is_scam
            else "No phishing patterns found, though always verify the domain spelling."
        ),
    }