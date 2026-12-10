# AI Log & Incident Analyzer

An asynchronous REST API microservice built with **FastAPI** for automated system log analysis and incident deduplication using local (**Ollama**) and cloud (**Google Gemini**) Large Language Models.

## Architecture & Key Features

* **Asynchronous Ingestion (`202 Accepted`)**: Uses FastAPI `BackgroundTasks` to accept incoming logs immediately without blocking client connections.
* **Smart Deduplication & Caching (Redis)**: Generates a SHA-256 fingerprint of normalized error messages to cache LLM responses for 24 hours, preventing redundant model inference and reducing token/compute costs.
* **Hybrid LLM Support**: Supports both local air-gapped inference via **Ollama** (`qwen2.5`) and cloud inference via **Google Gemini API** (`gemini-3.1-flash-lite`) with strict JSON structured outputs.
* **Persistent Incident Tracking (SQLAlchemy 2.0 + PostgreSQL / SQLite)**: Stores unique incidents asynchronously and tracks `occurrence_count` and `last_seen` timestamps.
* **Webhook Notifications**: Delivers completed analysis results back to client services via asynchronous HTTP POST callbacks (`httpx`).

## Tech Stack

* **Backend**: Python 3.12, FastAPI, Uvicorn, Pydantic v2
* **Database & Cache**: SQLAlchemy 2.0 (Async), PostgreSQL (`asyncpg`) / SQLite (`aiosqlite`), Redis
* **AI / LLM**: Ollama REST API, Google GenAI SDK
* **Testing & Deployment**: PyTest, Docker, Docker Compose

## Quick Start (Docker Compose)

1. **Clone the repository and configure environment:**
   ```bash
   git clone https://github.com
   cd fastapi-ai-log-analyzer
   cp .env.example .env
   ```
   *(Optional: add your `GEMINI_API_KEY` to `.env` if you plan to use the cloud provider).*

1a. **OPTIONAL: If using WSL (example - 'cd /mnt/c/AAA_OLEG_AAA/GIT-REPOS/fastapi-ai-log-analyzer')**
   ```bash
   cd /mnt/c/path_to_project_dir
   ```

2. **Ensure local Ollama is running (for local inference):**
   ```bash
   ollama run qwen2.5:3b
   ```

3. **Start the full stack (FastAPI + Redis + PostgreSQL):**
   ```bash
   docker compose up --build
   ```

4. **Explore Interactive API Docs:**
   Open [http://127.0.0.1:8200/docs](http://127.0.0.1:8200/docs) in your browser.

## Local Development (Without Docker)

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Start a local Redis instance (e.g., via WSL/Linux):
   ```bash
   sudo service redis-server start
   ```
3. Run the FastAPI server (defaults to SQLite `incidents.db`):
   ```bash
   uvicorn main:app --host 127.0.0.1 --port 8200 --reload
   ```

## Testing & Demo Scripts

* **Run Unit Tests (with mocked LLM calls):**
  ```bash
  pytest -v
  ```
* **End-to-End Webhook Demo:**
  1. Start the mock webhook receiver: `python examples/webhook_receiver.py` (listens on port `9000`).
  2. Send a sample log payload: `python examples/send_test_log.py`.

## Troubleshooting (Windows WSL2)

1. **Allow virtual traffic through the virtual WSL adopter. Part-1.**
```bash
New-NetFirewallRule -DisplayName "Ollama WSL" -Direction Inbound -LocalPort 11434 -Protocol TCP -Action Allow
```

2. **Allow virtual traffic through the virtual WSL adopter. Part-1.**
```bash
Set-NetFirewallProfile -DisabledInterfaceAliases "vEthernet (WSL)"
```