import requests
import datetime

# python scripts/request_async_gemini.py

data = {
    "comp_id": "NODE-042",
    "bot_part": "PROXY_SERVICE",
    "session_info": "sess_111",
    "log_text": f"{datetime.datetime.now()} => ERROR - [WinSock] Connection reset by peer (10054) on port 8200",
    "provider": "gemini",
    "callback_url": "http://127.0.0.1:9000/webhook/result"
}

resp = requests.get("http://127.0.0.1:8200/health")
print(resp.status_code, resp.json())

resp = requests.post("http://127.0.0.1:8200/api/v1/analyze-async", json=data)
print(resp.status_code, resp.text)