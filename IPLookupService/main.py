"""IP Lookup microservice (Big Pool microservice #1).

What it does
------------
Takes an IP address and answers, in plain language, "is this address
something I should worry about?" It returns who owns the address (when
known), where it is, a risk level (low / medium / high / unknown), and a list
of reasons written for non-experts.

How other programs use it (communication contract)
--------------------------------------------------
    POST http://127.0.0.1:8002/api/v1/ip/lookup
    Content-Type: application/json
    {"ip": "8.8.8.8"}

    200 OK -> {"ip": "8.8.8.8", "risk_level": "low", "verdict": "...",
               "reasons": [{"title": "...", "explanation": "..."}], ...}
    400    -> {"error_code": "INVALID_IP", "message": "...", "field": "ip"}

    GET  http://127.0.0.1:8002/health  -> {"status": "ok", ...}

Where the data comes from
-------------------------
1. Python's built-in `ipaddress` module tells us whether an address is a
   home/private address, the computer itself (loopback), and so on.
2. known_networks.json (next to this file) lists well-known services (Google,
   Cloudflare...) and a small watch list. Entries marked "sample" are demo
   data, not real threat intelligence. Edit the file to add your own.
3. Optional live lookup: if IP_LOOKUP_ONLINE is not "0", the service also asks
   the free ip-api.com service for the owner and country. If that fails (no
   internet, rate limit), it quietly falls back to offline data, so the demo
   always works.

Run it (from inside this folder):
    uvicorn main:app --port 8002
"""
import ipaddress
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

import httpx
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s ip-lookup: %(message)s")
logger = logging.getLogger("ip-lookup")

DATA_FILE = Path(__file__).resolve().parent / "known_networks.json"
ONLINE = os.getenv("IP_LOOKUP_ONLINE", "1") != "0"
ONLINE_URL = "http://ip-api.com/json/{ip}?fields=status,message,country,city,isp,org,proxy,hosting"

app = FastAPI(title="IP Lookup Microservice", version="1.0.0")


# ---------------------------------------------------------------------------
# Request / response shapes
# ---------------------------------------------------------------------------
class LookupRequest(BaseModel):
    ip: str = Field(..., description="IPv4 or IPv6 address, e.g. 8.8.8.8")


class Reason(BaseModel):
    title: str
    explanation: str


class LookupResponse(BaseModel):
    ip: str
    version: int                 # 4 or 6
    category: str                # private, public, loopback, ...
    owner: str | None
    location: str | None
    risk_level: str              # low, medium, high, unknown
    risk_score: int              # 0 (safe) to 100 (dangerous)
    verdict: str                 # one plain-language sentence
    reasons: list[Reason]        # the "Why?" behind the verdict
    advice: list[str]            # what the user could do next
    data_source: str             # "offline" or "offline + ip-api.com"
    checked_at_utc: str


class ErrorResponse(BaseModel):
    error_code: str
    message: str
    field: str | None = None


# Every error comes back in the same JSON shape, so the caller can show it.
@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(status_code=422, content={
        "error_code": "VALIDATION_ERROR",
        "message": "The request must be JSON like {\"ip\": \"8.8.8.8\"}.",
        "field": "ip"})


# ---------------------------------------------------------------------------
# Data helpers
# ---------------------------------------------------------------------------
def load_known_networks() -> list[dict]:
    """Read known_networks.json. Re-read on each call so edits apply at once."""
    with open(DATA_FILE, encoding="utf-8") as f:
        entries = json.load(f)["networks"]
    for e in entries:
        e["_net"] = ipaddress.ip_network(e["network"], strict=False)
    return entries


def find_known(ip: ipaddress._BaseAddress) -> dict | None:
    """Return the most specific known_networks entry that contains ip."""
    matches = [e for e in load_known_networks() if e["_net"].version == ip.version and ip in e["_net"]]
    return max(matches, key=lambda e: e["_net"].prefixlen) if matches else None


def online_lookup(ip: str) -> dict | None:
    """Ask ip-api.com about a public address. Returns None on any failure."""
    if not ONLINE:
        return None
    try:
        r = httpx.get(ONLINE_URL.format(ip=ip), timeout=2.5)
        data = r.json()
        return data if data.get("status") == "success" else None
    except (httpx.HTTPError, ValueError) as exc:
        logger.info("Online lookup unavailable (%s); using offline data only", exc.__class__.__name__)
        return None


SPECIAL_RANGES = [
    # (test, category, title, explanation)
    ("is_loopback", "loopback", "This is your own computer",
     "Addresses starting with 127 (or ::1) always mean 'this same device'. Traffic to it never leaves your computer."),
    ("is_link_local", "link-local", "This is a local, self-assigned address",
     "Devices give themselves these addresses (169.254.x.x) when they can't get one from the router. They only work on your own network."),
    ("is_multicast", "multicast", "This is a group (multicast) address",
     "It's used to send the same data to many devices at once, like streaming on a local network. It isn't a single computer."),
    ("is_unspecified", "unspecified", "This address means 'no address'",
     "0.0.0.0 is a placeholder that programs use before they have a real address."),
    ("is_private", "private", "This is a private (home or office) address",
     "Addresses like 192.168.x.x and 10.x.x.x only exist inside a home or office network. They can't be reached from the internet, so they're usually your router, a printer, or another device you own."),
    ("is_reserved", "reserved", "This address is reserved",
     "This range is set aside by internet standards and isn't used by normal websites or computers."),
]


def assess(ip_text: str) -> dict:
    """Build the full plain-language assessment for one address."""
    ip = ipaddress.ip_address(ip_text.strip())
    reasons: list[dict] = []
    advice: list[str] = []
    owner = location = None
    category = "public"
    score = 20  # a public address we know nothing bad about starts at "low"
    source = "offline"

    known = find_known(ip)

    # 1. Special ranges (home network, this computer...) are never a threat by themselves
    special = next((s for s in SPECIAL_RANGES if getattr(ip, s[0])), None)
    if special and not (known and known["kind"] == "watchlist"):
        _, category, title, explanation = special
        reasons.append({"title": title, "explanation": explanation})
        owner = "Your own device or local network"
        score = 5
        advice.append("No action needed. If you don't recognize the device, check your router's list of connected devices.")
    else:
        # 2. Look the address up in our offline list
        if known:
            owner = known.get("owner")
            location = known.get("location")
            score = known["risk_score"]
            reasons.append({"title": known["title"], "explanation": known["explanation"]})
            advice.extend(known.get("advice", []))
            if known["kind"] == "known_good" and not advice:
                advice.append("No action needed. This is a normal, trusted service.")
        # 3. Optionally ask the live service for owner/location and extra flags
        live = online_lookup(str(ip))
        if live:
            source = "offline + ip-api.com"
            owner = owner or live.get("org") or live.get("isp")
            location = location or ", ".join(p for p in (live.get("city"), live.get("country")) if p) or None
            if live.get("proxy"):
                score = max(score, 60)
                reasons.append({"title": "It hides who is really behind it",
                                "explanation": "This address belongs to a proxy or VPN. These are often legitimate, "
                                               "but attackers also use them to hide where they really are."})
            if live.get("hosting") and not known:
                score = max(score, 35)
                reasons.append({"title": "It's a server in a data center, not a home",
                                "explanation": "Websites and cloud apps run on addresses like this. That's normal for "
                                               "websites, but unusual if it's trying to log in to your accounts."})
        if not known and not reasons:
            reasons.append({"title": "No problems found in our list",
                            "explanation": "This address isn't on our watch list. That's a good sign, but it isn't a "
                                           "guarantee: new bad addresses appear every day."})
        if not advice:
            advice.append("If this address appeared in a login alert you didn't expect, change that account's password.")

    level = "high" if score >= 70 else "medium" if score >= 40 else "low"
    if category == "public" and not known and source == "offline":
        level = "unknown" if score < 40 else level

    verdict = {
        "low": "Low risk: nothing suspicious found about this address.",
        "medium": "Be careful: this address has some warning signs.",
        "high": "High risk: this address is on our watch list.",
        "unknown": "Not enough information: we couldn't find anything bad, but we also don't know who owns it.",
    }[level]
    if owner and category == "public" and level in ("low", "unknown"):
        verdict = verdict.rstrip(".") + f". It belongs to {owner}."

    return {
        "ip": str(ip), "version": ip.version, "category": category,
        "owner": owner, "location": location,
        "risk_level": level, "risk_score": score, "verdict": verdict,
        "reasons": reasons, "advice": advice, "data_source": source,
        "checked_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return {"status": "ok", "service": "ip-lookup", "version": "1.0.0", "online_lookups": ONLINE}


@app.post("/api/v1/ip/lookup", response_model=LookupResponse,
          responses={400: {"model": ErrorResponse}})
def lookup(req: LookupRequest):
    """Assess one IP address and explain the result in plain language."""
    logger.info("Request received: lookup %s", req.ip)
    try:
        result = assess(req.ip)
    except ValueError:
        return JSONResponse(status_code=400, content={
            "error_code": "INVALID_IP",
            "message": f"'{req.ip}' isn't an IP address. An IP address looks like 8.8.8.8 (four numbers from 0 to 255 separated by dots).",
            "field": "ip"})
    logger.info("Response sent: %s is %s", result["ip"], result["risk_level"])
    return result
