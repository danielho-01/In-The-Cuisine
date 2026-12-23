from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


@patch("app.core.rate_limit.redis_client")
def test_login_returns_429_when_rate_limit_exceeded(mock_redis):
    mock_redis.eval.return_value = 240

    response = client.post(
        "/auth/login",
        json={
            "email": "customer@example.com",
            "password": "Password123!",
        },
    )

    assert response.status_code == 429

    assert response.json()["detail"] == (
        "Too many login attempts. "
        "Please try again later."
    )

    assert response.headers["Retry-After"] == "240"

    mock_redis.eval.assert_called_once()