from app.models import Employee, User

from .conftest import TEST_PASSWORD, login


def test_healthz(client):
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "ok"


def test_dashboard_requires_login(client):
    resp = client.get("/")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_login_success(client):
    resp = login(client)
    assert resp.status_code == 302
    assert client.get("/").status_code == 200


def test_register_enforces_password_policy(client, app):
    resp = client.post("/register", data={"username": "bob", "email": "bob@test.example.com", "password": "weak", "confirm_password": "weak"})
    assert resp.status_code == 200
    with app.app_context():
        assert User.query.filter_by(username="bob").first() is None


def test_register_and_password_is_hashed(client, app):
    client.post("/register", data={"username": "bob", "email": "bob@test.example.com", "password": TEST_PASSWORD, "confirm_password": TEST_PASSWORD})
    with app.app_context():
        bob = User.query.filter_by(username="bob").one()
        assert bob.password_hash.startswith("$2b$")
        assert bob.check_password(TEST_PASSWORD)


def test_employee_crud(client, app):
    login(client)
    client.post("/employees/new", data={"name": "New Hire", "email": "new@test.example.com", "department": "DevOps", "role": "SRE", "status": "Active"})
    with app.app_context():
        emp = Employee.query.filter_by(email="new@test.example.com").one()
        emp_id = emp.id
    client.post(f"/employees/{emp_id}/edit", data={"name": "New Hire", "email": "new@test.example.com", "department": "Security", "role": "SRE", "status": "Active"})
    with app.app_context():
        assert Employee.query.get(emp_id).department == "Security"
    client.post(f"/employees/{emp_id}/delete")
    with app.app_context():
        assert Employee.query.get(emp_id) is None


def test_api_list_and_create(client):
    login(client)
    resp = client.get("/api/v1/employees")
    assert resp.status_code == 200
    assert resp.get_json()["total"] == 1
    resp = client.post("/api/v1/employees", json={"name": "Api User", "email": "api@test.example.com", "department": "HR", "role": "Recruiter"})
    assert resp.status_code == 201
    assert client.post("/api/v1/employees", json={"name": "x"}).status_code == 400


def test_metrics_endpoint(client):
    client.get("/healthz")
    body = client.get("/metrics").get_data(as_text=True)
    assert "sentinelstack_http_requests_total" in body
