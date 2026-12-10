import os
import json
import uuid
import hashlib
import httpx
import redis.asyncio as redis

from fastapi import FastAPI, HTTPException, BackgroundTasks, Query

from typing import Literal, Optional
from pydantic import BaseModel, Field, HttpUrl

from dotenv import load_dotenv
from google import genai
from google.genai import types

from contextlib import asynccontextmanager
from sqlalchemy import select
from database import AsyncSessionLocal, IncidentLog, init_db

from datetime import datetime, timezone


# pip install -r requirements.txt

# uvicorn main:app --host 0.0.0.0 --port 8200 --reload

# Swagger: http://127.0.0.1:8200/docs


load_dotenv()


# Підключення до Redis (переконайся, що у WSL Ubuntu запущено: sudo service redis-server start)
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
redis_client = redis.from_url(REDIS_URL, decode_responses=True)


# Глобальний стан для перевикористання клієнта та робочої моделі
_gemini_client: genai.Client | None = None
_active_gemini_model: str | None = None

def get_gemini_client() -> genai.Client | None:
    global _gemini_client
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return None
    if _gemini_client is None:
        _gemini_client = genai.Client(
            api_key=api_key,
            http_options=types.HttpOptions(timeout=10000)  # 10 сек таймаут для швидкої перевірки
        )
    return _gemini_client

async def resolve_active_gemini_model():
    """
    Викликається один раз при старті сервера: перевіряє модель з .env або знаходить першу живу.
    """
    global _active_gemini_model
    client = get_gemini_client()
    if not client:
        print("[Gemini] GEMINI_API_KEY не задано, хмарний провайдер вимкнено.")
        return

    preferred_model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash")
    candidates = [preferred_model]

    # Додаємо запасні швидкі flash-моделі зі списку доступних для ключа
    async for m in await client.aio.models.list():
        name = m.name.replace("models/", "")
        if "gemini" in name and "flash" in name and name not in candidates:
            candidates.append(name)

    for model_name in candidates:
        try:
            await client.aio.models.generate_content(
                model=model_name,
                contents="ping"
            )
            _active_gemini_model = model_name
            print(f"[Gemini] Активна модель визначена на старті: {_active_gemini_model}")
            return
        except Exception:
            print(f"[Gemini] Модель {model_name} недоступна, перевіряємо наступну...")

    print("[Gemini] Увага: жодна модель Gemini зараз не відповідає.")


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    await resolve_active_gemini_model()
    yield


app = FastAPI(
    title="AI Log & Incident Analyzer",
    description="REST API для автоматичного аналізу системних логів за допомогою локальних (Ollama) та хмарних (Gemini) LLM.",
    version="1.2.0",
    lifespan=lifespan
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


async def save_incident_to_db(log_hash: str, req: LogRequest, result: dict):
    async with AsyncSessionLocal() as session:
        stmt = select(IncidentLog).where(IncidentLog.log_hash == log_hash)
        existing = (await session.execute(stmt)).scalar_one_or_none()

        if existing:
            # Якщо такий інцидент уже був — просто збільшуємо лічильник повторів!
            existing.occurrence_count += 1
            existing.last_seen = datetime.now(timezone.utc).replace(tzinfo=None)
            existing.comp_id = req.comp_id
        else:
            # Якщо це нова помилка — створюємо новий запис у базі
            new_incident = IncidentLog(
                log_hash=log_hash,
                comp_id=req.comp_id,
                bot_part=req.bot_part,
                severity=result.get("severity", "UNKNOWN"),
                raw_log=req.log_text,
                root_cause=result.get("root_cause", "Не визначено"),
                recommended_action=result.get("recommended_action", "Потрібна ручна перевірка"),
                provider_used=req.provider,
                occurrence_count=1
            )
            session.add(new_incident)

        await session.commit()


# 2. Допоміжні функції для роботи з LLM та кешем
def get_log_hash(bot_part: str, log_text: str) -> str:
    """
    Створює унікальний SHA-256 відбиток помилки для дедуплікації (ігноруючи час до '=>')
    """
    clean_msg = log_text.split("=>")[-1].strip() if "=>" in log_text else log_text.strip()
    raw_key = f"{bot_part}:{clean_msg}"
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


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


async def analyze_with_gemini(prompt: str) -> dict:
    client = get_gemini_client()
    if not client or not _active_gemini_model:
        raise HTTPException(status_code=503, detail="Gemini API не налаштовано або всі моделі недоступні")

    try:
        response = await client.aio.models.generate_content(
            model=_active_gemini_model,
            contents=prompt,
            config=types.GenerateContentConfig(response_mime_type="application/json")
        )
        return json.loads(response.text)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Помилка Gemini API ({_active_gemini_model}): {str(e)}")


# 3. Синхронний ендпоінт (залишений для зворотної сумісності з юніт-тестами)
@app.post("/api/v1/analyze", response_model=AnalysisResponse)
async def analyze_log(request: LogRequest):
    """
    Old-Slow-useless
    """
    prompt = build_prompt(request)

    if request.provider == "ollama":
        result = await analyze_with_ollama(prompt)
    else:
        result = await analyze_with_gemini(prompt)

    return AnalysisResponse(
        service_name=request.bot_part,
        provider_used=request.provider,
        severity=result.get("severity", "UNKNOWN"),
        root_cause=result.get("root_cause", "Не визначено"),
        recommended_action=result.get("recommended_action", "Потрібна ручна перевірка")
    )


# 4. Функція, яка виконуватиметься у фоні ПІСЛЯ відповіді клієнту
async def process_log_in_background(task_id: str, request: LogRequest):
    await redis_client.setex(
        f"task:{task_id}",
        86400,
        json.dumps({"status": "processing", "comp_id": request.comp_id, "bot_part": request.bot_part})
    )

    log_hash = get_log_hash(request.bot_part, request.log_text)
    cache_key = f"llm_cache:{request.provider}:{log_hash}"

    try:
        cached_result = await redis_client.get(cache_key)
        if cached_result:
            result = json.loads(cached_result)
            from_cache = True

        else:
            prompt = build_prompt(request)
            if request.provider == "ollama":
                result = await analyze_with_ollama(prompt)
            else:
                result = await analyze_with_gemini(prompt)

            await redis_client.setex(cache_key, 86400, json.dumps(result))
            from_cache = False

        final_data = {
            "task_id": task_id,
            "status": "completed",
            "from_cache": from_cache,
            "comp_id": request.comp_id,
            "bot_part": request.bot_part,
            "provider_used": request.provider,
            "severity": result.get("severity", "UNKNOWN"),
            "root_cause": result.get("root_cause", "Не визначено"),
            "recommended_action": result.get("recommended_action", "Потрібна ручна перевірка"),
        }

        await save_incident_to_db(log_hash, request, result)
        await redis_client.setex(f"task:{task_id}", 86400, json.dumps(final_data))

        # Якщо клієнт передав callback_url — відправляємо йому результат POST-запитом!
        if request.callback_url:
            async with httpx.AsyncClient(timeout=10.0) as client:
                try:
                    await client.post(str(request.callback_url), json=final_data)
                except httpx.RequestError as hook_err:
                    print(f"[Webhook Error] Не вдалося доставити на {request.callback_url}: {hook_err}")

    except Exception as e:
        await redis_client.setex(
            f"task:{task_id}",
            86400,
            json.dumps({"status": "failed", "error": str(e)})
        )


# 5. Ендпоінт швидкого прийому логу (повертає 202 Accepted миттєво)
@app.post("/api/v1/analyze-async", status_code=202)
async def analyze_log_async(request: LogRequest, background_tasks: BackgroundTasks):
    task_id = str(uuid.uuid4())

    initial_data = {
        "status": "queued",
        "comp_id": request.comp_id,
        "bot_part": request.bot_part
    }
    await redis_client.setex(f"task:{task_id}", 86400, json.dumps(initial_data))

    # Додаємо важку задачу у фонову чергу FastAPI
    background_tasks.add_task(process_log_in_background, task_id, request)

    return {
        "message": "Лог прийнято в обробку",
        "task_id": task_id,
        "check_url": f"/api/v1/tasks/{task_id}"
    }


# 6. Ендпоінт для перевірки результату за task_id
@app.get("/api/v1/tasks/{task_id}")
async def get_task_status(task_id: str):
    raw_task = await redis_client.get(f"task:{task_id}")

    if not raw_task:
        raise HTTPException(status_code=404, detail="Задачу з таким ID не знайдено")

    return {"task_id": task_id, **json.loads(raw_task)}


# 7. Ендпоінт для перегляду історії інцидентів (із фільтрацією за критичністю)
@app.get("/api/v1/incidents")
async def list_incidents(
    severity: Optional[str] = Query(default=None, description="Фільтр за рівнем: LOW, MEDIUM, HIGH, CRITICAL"),
    limit: int = Query(default=20, le=100)
):
    async with AsyncSessionLocal() as session:
        stmt = select(IncidentLog).order_by(IncidentLog.last_seen.desc()).limit(limit)
        if severity:
            stmt = stmt.where(IncidentLog.severity == severity.upper())
        rows = (await session.execute(stmt)).scalars().all()
        return rows


@app.get("/health")
async def health_check():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8200, reload=True)
