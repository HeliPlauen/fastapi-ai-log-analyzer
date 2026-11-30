import requests

# python scripts/request_task.py

resp = requests.get("http://127.0.0.1:8200/api/v1/tasks/efd343db-173a-4445-ad68-195cab95e067")
print(resp.status_code, resp.json())

