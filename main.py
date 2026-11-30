import os
import json
import httpx
import uuid

from fastapi import FastAPI, HTTPException, BackgroundTasks

from typing import Literal, Optional
from pydantic import BaseModel, Field, HttpUrl

from dotenv import load_dotenv
from google import genai
from google.genai import types


# pip install -r requirements.txt

# uvicorn main:app --host 0.0.0.0 --port 8200 --reload

# Swagger: http://127.0.0.1:8200/docs


# Тимчасове сховище результатів у пам'яті (на Кроці 3-4 замінимо на Redis та БД)
tasks_storage: dict[str, dict] = {}


load_dotenv()

app = FastAPI(
    title="AI Log & Incident Analyzer",
    description="REST API для автоматичного аналізу системних логів за допомогою локальних (Ollama) та хмарних (Gemini) LLM.",
    version="1.0.0"
)


# 1. Моделі запиту та відповіді (Pydantic)
class LogRequest(BaseModel):
    comp_id: str = Field(..., examples=["NODE-042",], description="Ідентифікатор робочої станції")
    bot_part: str = Field(..., examples=["PROXY_SERVICE",], description="Модуль або служба, що згенерувала лог")
    session_info: Optional[str] = Field(default=None, examples=["sess_9812a",], description="ID поточної сесії")

    log_text: str = Field(
        ...,
        examples=["14:22:01:450120 => ERROR - [WinSock] Connection reset by peer (10054) on port 8200",],
    )
    provider: Literal["ollama", "gemini"] = Field(
        default="ollama",
        description="Вибір LLM-провайдера: локальний або хмарний"
    )

    # Нове поле: адреса, куди наш сервер має відстукати після завершення аналізу
    callback_url: Optional[HttpUrl] = Field(
        default=None,
        examples=["http://127.0.0.1:9000/webhook/result"],
        description="URL клієнта для надсилання результату (Webhook)"
    )


class AnalysisResponse(BaseModel):
    service_name: str
    provider_used: str
    severity: str
    root_cause: str
    recommended_action: str


# 2. Допоміжні функції для роботи з LLM
def build_prompt(req: LogRequest) -> str:
    return f"""
Ти — досвідчений DevOps та системний інженер. Проаналізуй цей лог помилки.
Вузол: {req.comp_id} | Модуль: {req.bot_part} | Сесія: {req.session_info or 'N/A'}

Поверни відповідь СУВОРО у форматі JSON з трьома ключами (без маркдауну і зайвого тексту):
{{
    "severity": "LOW | MEDIUM | HIGH | CRITICAL",
    "root_cause": "коротке пояснення причини українською мовою",
    "recommended_action": "конкретний крок для виправлення українською мовою"
}}

Лог:
{req.log_text}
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


# Основний ендпоінт
@app.post("/api/v1/analyze", response_model=AnalysisResponse)
async def analyze_log(request: LogRequest):
    """
    Old-Slow-useless
    """
    prompt = build_prompt(request)

    if request.provider == "ollama":
        result = await analyze_with_ollama(prompt)
    else:
        result = analyze_with_gemini(prompt)

    return AnalysisResponse(
        service_name=request.bot_part,
        provider_used=request.provider,
        severity=result.get("severity", "UNKNOWN"),
        root_cause=result.get("root_cause", "Не визначено"),
        recommended_action=result.get("recommended_action", "Потрібна ручна перевірка")
    )


# 1. Функція, яка виконуватиметься у фоні ПІСЛЯ відповіді клієнту
async def process_log_in_background(task_id: str, request: LogRequest):
    tasks_storage[task_id]["status"] = "processing"
    prompt = build_prompt(request)

    try:
        if request.provider == "ollama":
            result = await analyze_with_ollama(prompt)
        else:
            result = analyze_with_gemini(prompt)

        final_data = {
            "task_id": task_id,
            "status": "completed",
            "comp_id": request.comp_id,
            "bot_part": request.bot_part,
            "provider_used": request.provider,
            "severity": result.get("severity", "UNKNOWN"),
            "root_cause": result.get("root_cause", "Не визначено"),
            "recommended_action": result.get("recommended_action", "Потрібна ручна перевірка"),
        }

        tasks_storage[task_id] = final_data

        # Якщо клієнт передав callback_url — відправляємо йому результат POST-запитом!
        if request.callback_url:
            async with httpx.AsyncClient(timeout=10.0) as client:
                try:
                    await client.post(str(request.callback_url), json=final_data)
                except httpx.RequestError as hook_err:
                    print(f"[Webhook Error] Не вдалося доставити на {request.callback_url}: {hook_err}")

    except Exception as e:
        tasks_storage[task_id] = {
            "status": "failed",
            "error": str(e)
        }


# 2. Ендпоінт швидкого прийому логу (повертає 202 Accepted миттєво)
@app.post("/api/v1/analyze-async", status_code=202)
async def analyze_log_async(request: LogRequest, background_tasks: BackgroundTasks):
    task_id = str(uuid.uuid4())

    # Створюємо запис зі статусом 'queued'
    tasks_storage[task_id] = {
        "status": "queued",
        "comp_id": request.comp_id,
        "bot_part": request.bot_part
    }

    # Додаємо важку задачу у фонову чергу FastAPI
    background_tasks.add_task(process_log_in_background, task_id, request)

    return {
        "message": "Лог прийнято в обробку",
        "task_id": task_id,
        "check_url": f"/api/v1/tasks/{task_id}"
    }


# 3. Ендпоінт для перевірки результату за task_id
@app.get("/api/v1/tasks/{task_id}")
async def get_task_status(task_id: str):
    task = tasks_storage.get(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Задачу з таким ID не знайдено")
    return {"task_id": task_id, **task}


@app.get("/health")
async def health_check():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8200, reload=True)
