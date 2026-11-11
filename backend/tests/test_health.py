def test_liveness_does_not_require_database(client):
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers.get("x-correlation-id")
    assert response.headers.get("x-request-id")


def test_readiness_fails_closed_when_database_is_unavailable(client):
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json() == {
        "status": "not_ready",
        "dependencies": {"database": "unavailable"},
    }
    assert "127.0.0.1" not in response.text


def test_valid_request_id_is_preserved_as_untrusted_metadata(client):
    response = client.get("/health/live", headers={"X-Request-ID": "trace-123.abc"})
    assert response.headers["x-request-id"] == "trace-123.abc"


def test_invalid_request_id_is_replaced(client):
    response = client.get("/health/live", headers={"X-Request-ID": "bad\r\nX-Evil: yes"})
    assert response.status_code == 200
    assert response.headers["x-request-id"].startswith("req_")
    assert "x-evil" not in response.headers


def test_correlation_id_is_generated_not_caller_controlled(client):
    response = client.get(
        "/health/live",
        headers={"X-Correlation-ID": "caller-controlled"},
    )
    assert response.headers["x-correlation-id"] != "caller-controlled"


def test_unhandled_errors_return_generic_envelope_with_correlation(client):
    response = client.get("/test-error")
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "INTERNAL_ERROR"
    assert "sensitive database connection detail" not in response.text
    assert response.headers.get("x-correlation-id")
    assert response.headers.get("x-request-id")
