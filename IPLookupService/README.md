# IP Lookup microservice
Takes an IP address, returns owner, location, risk level and plain-language reasons. Request: POST /api/v1/ip/lookup {"ip": "8.8.8.8"}.

## Run
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn main:app --port 8002
```
Check it at http://127.0.0.1:8002/health. Tests: `python -m pytest`.
The Security Dashboard calls this service over HTTP; nothing imports this code.
