from unittest.mock import patch, AsyncMock
from fastapi.testclient import TestClient
from main import app


# python -m pytest tests_unittests/test_main.py


client = TestClient(app)


def test_health_check():
    """
    Перевірка, що сервер живий і відповідає 200 OK
    """
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_analyze_log_validation_error():
    """
    Перевірка Pydantic: якщо не передати обов'язкові поля, має бути 422
    """
    response = client.post("/api/v1/analyze", json={"comp_id": "NODE-01"})
    assert response.status_code == 422


@patch("main.analyze_with_ollama", new_callable=AsyncMock)
def test_analyze_log_ollama_success(mock_ollama):
    """
    Тест успішного аналізу логу з підміною виклику Ollama (без реальної LLM)
    """

    # Задаємо фейкову відповідь, яку нібито повернула нейромережа
    mock_ollama.return_value = {
        "severity": "CRITICAL",
        "root_cause": "Тестова причина збою",
        "recommended_action": "Тестова дія для виправлення"
    }

    payload = {
        "comp_id": "NODE-042",
        "bot_part": "PROXY_SERVICE",
        "session_info": "sess_111",
        "log_text": "14:22:01 => CRITICAL - Memory leak detected",
        "provider": "ollama"
    }

    response = client.post("/api/v1/analyze", json=payload)

    assert response.status_code == 200
    data = response.json()
    assert data["severity"] == "CRITICAL"
    assert data["root_cause"] == "Тестова причина збою"
    assert data["provider_used"] == "ollama"
    # Перевіряємо, що функція виклику Ollama справді викликалася рівно 1 раз
    mock_ollama.assert_called_once()
