import os
import json
import httpx
from typing import Literal
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from dotenv import load_dotenv
from google import genai
from google.genai import types


# pip install -r requirements.txt


load_dotenv()

app = FastAPI(
    title="AI Log & Incident Analyzer",
    description="REST API для автоматичного аналізу системних логів за допомогою локальних (Ollama) та хмарних (Gemini) LLM.",
    version="1.0.0"
)


# 1. Моделі запиту та відповіді (Pydantic)
class LogRequest(BaseModel):
    service_name: str = Field(..., example="auth-proxy-service")
    log_text: str = Field(...,
                          example="ERROR 2026-11-29 14:22:01 [WinSock] Connection reset by peer (10054) on port 8200")
    provider: Literal["ollama", "gemini"] = Field(default="ollama",
                                                  description="Вибір провайдера: локальний або хмарний")


class AnalysisResponse(BaseModel):
    service_name: str
    provider_used: str
    severity: str
    root_cause: str
    recommended_action: str


# 2. Допоміжні функції для роботи з LLM
def build_prompt(service: str, log: str) -> str:
    return f"""
Ти — досвідчений DevOps та системний інженер. Проаналізуй цей лог помилки із сервісу '{service}'.
Поверни відповідь СУВОРО у форматі JSON з трьома ключами (без маркдауну і зайвого тексту):
{{
    "severity": "LOW | MEDIUM | HIGH | CRITICAL",
    "root_cause": "коротке пояснення причини українською мовою",
    "recommended_action": "конкретний крок для виправлення українською мовою"
}}

Лог:
{log}
"""


async def analyze_with_ollama(prompt: str) -> dict:
    ollama_url = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
    model_name = os.getenv("OLLAMA_MODEL", "qwen2.5:3b")

    async with httpx.AsyncClient(timeout=30.0) as client:
        try:
            resp = await client.post(
                ollama_url,
                json={
                    "model": model_name,
                    "prompt": prompt,
                    "format": "json",  # Змушуємо Ollama гарантовано повернути валідний JSON
                    "stream": False
                }
            )
            resp.raise_for_status()
            raw_text = resp.json().get("response", "{}")
            return json.loads(raw_text)
        except httpx.RequestError as e:
            raise HTTPException(status_code=503, detail=f"Локальна Ollama недоступна: {str(e)}")
        except json.JSONDecodeError:
            raise HTTPException(status_code=502, detail="Не вдалося розпарсити JSON від Ollama")


def analyze_with_gemini(prompt: str) -> dict:
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        raise HTTPException(status_code=500, detail="GEMINI_API_KEY не налаштовано в середовищі")

    client = genai.Client(api_key=api_key, http_options=types.HttpOptions(timeout=15000))
    try:
        response = client.models.generate_content(
            model="gemini-3.1-flash-lite",
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json"  # Гарантований JSON від Gemini
            )
        )
        return json.loads(response.text)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Помилка Gemini API: {str(e)}")


# 3. Основний ендпоінт
@app.post("/api/v1/analyze", response_model=AnalysisResponse)
async def analyze_log(request: LogRequest):
    prompt = build_prompt(request.service_name, request.log_text)

    if request.provider == "ollama":
        result = await analyze_with_ollama(prompt)
    else:
        result = analyze_with_gemini(prompt)

    return AnalysisResponse(
        service_name=request.service_name,
        provider_used=request.provider,
        severity=result.get("severity", "UNKNOWN"),
        root_cause=result.get("root_cause", "Не визначено"),
        recommended_action=result.get("recommended_action", "Потрібна ручна перевірка")
    )


@app.get("/health")
async def health_check():
    return {"status": "ok"}
