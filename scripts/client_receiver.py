from fastapi import FastAPI, Request
import uvicorn

# python scripts/client_receiver.py

receiver_app = FastAPI()

@receiver_app.post("/webhook/result")
async def receive_webhook(request: Request):
    data = await request.json()
    print("\n🔔 [ОТРИМАНО WEBHOOK ВІД АНАЛІЗАТОРА]:")
    print(data)
    return {"received": True}

if __name__ == "__main__":
    uvicorn.run(receiver_app, host="127.0.0.1", port=9000)
