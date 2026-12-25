from sqlalchemy import func, inspect, select
from sqlalchemy.orm import Session

from app.database import make_engine
from app.errors import ApiError
from app.models import Finding, Scan


def test_health_ok(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "ok", "version": "0.1.0"}


def test_health_reports_database_failure(client, app, tmp_path):
    app.state.engine = make_engine(f"sqlite:///{tmp_path / 'missing' / 'x.db'}")
    response = client.get("/health")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "database_unavailable"
    assert str(tmp_path) not in response.text


def test_openapi_docs_available(client):
    assert client.get("/docs").status_code == 200
    assert "/health" in client.get("/openapi.json").json()["paths"]


def test_tables_created_on_startup(client, app):
    assert set(inspect(app.state.engine).get_table_names()) == {"scans", "findings", "ai_reviews"}


def test_unknown_route_uses_error_shape(client):
    response = client.get("/nope")
    assert response.status_code == 404
    assert response.json() == {
        "error": {"code": "not_found", "message": "Not Found", "details": []}
    }


def test_wrong_method_keeps_allow_header(client):
    response = client.post("/health")
    assert response.status_code == 405
    assert response.json()["error"]["code"] == "method_not_allowed"
    assert response.headers["allow"] == "GET"


def test_api_error_shape(client, app):
    @app.get("/_api_error")
    def fail():
        raise ApiError(413, "too_large", "Too big.", ["a.tf"])

    response = client.get("/_api_error")
    assert response.status_code == 413
    assert response.json() == {
        "error": {"code": "too_large", "message": "Too big.", "details": ["a.tf"]}
    }


def test_validation_error_does_not_echo_input(client, app):
    @app.get("/_typed")
    def typed(n: int):
        return n

    response = client.get("/_typed", params={"n": "hunter2"})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
    assert response.json()["error"]["details"][0]["field"] == "query.n"
    assert "hunter2" not in response.text


def test_unexpected_error_hides_internals(client, app, caplog):
    @app.get("/_crash")
    def crash():
        raise RuntimeError("secret internals")

    response = client.get("/_crash")
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"
    assert "secret internals" not in response.text
    assert "secret internals" not in caplog.text
    assert "RuntimeError" in caplog.text


def test_deleting_scan_deletes_findings(client, app):
    with Session(app.state.engine) as session:
        scan = Scan(name="demo")
        scan.findings.append(
            Finding(
                rule_id="R", title="t", severity="High", status="fail",
                file="a.tf", resource="r", message="m", evidence="e", remediation="fix",
            )
        )
        session.add(scan)
        session.commit()
        session.delete(scan)
        session.commit()
        assert session.scalar(select(func.count()).select_from(Finding)) == 0
