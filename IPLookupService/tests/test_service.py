""" Tests for the IP Lookup microservice. Run `python -m pytest` inside this folder."""
import os
os.environ["IP_LOOKUP_ONLINE"] = "0"   # keep tests offline
from fastapi.testclient import TestClient
from main import app


def test_ip_lookup():
    c = TestClient(app)
    assert c.post("/api/v1/ip/lookup", json={"ip": "8.8.8.8"}).json()["risk_level"] == "low"
    assert c.post("/api/v1/ip/lookup", json={"ip": "198.51.100.23"}).json()["risk_level"] == "high"
    assert c.post("/api/v1/ip/lookup", json={"ip": "192.168.1.1"}).json()["category"] == "private"
    bad = c.post("/api/v1/ip/lookup", json={"ip": "hello"})
    assert bad.status_code == 400 and bad.json()["error_code"] == "INVALID_IP"
    assert c.post("/api/v1/ip/lookup", json={}).status_code == 422
