"""REST API v1 (session-authenticated; CSRF token required on writes via X-CSRFToken)."""
from flask import Blueprint, jsonify, request
from flask_login import login_required

from .extensions import db
from .main import admin_required
from .models import Employee, SecurityEvent

bp = Blueprint("api", __name__, url_prefix="/api/v1")

REQUIRED_FIELDS = ("name", "email", "department", "role")


@bp.get("/employees")
@login_required
def list_employees():
    page = max(int(request.args.get("page", 1)), 1)
    per_page = min(max(int(request.args.get("per_page", 20)), 1), 100)
    pagination = Employee.query.order_by(Employee.id).paginate(page=page, per_page=per_page, error_out=False)
    return jsonify(
        {"data": [e.to_dict() for e in pagination.items], "page": page, "total": pagination.total}
    )


@bp.get("/employees/<int:emp_id>")
@login_required
def get_employee(emp_id):
    return jsonify(db.get_or_404(Employee, emp_id).to_dict())


@bp.post("/employees")
@login_required
def create_employee():
    body = request.get_json(silent=True) or {}
    missing = [f for f in REQUIRED_FIELDS if not str(body.get(f, "")).strip()]
    if missing:
        return jsonify({"error": f"Missing fields: {', '.join(missing)}"}), 400
    if Employee.query.filter_by(email=body["email"].lower()).first():
        return jsonify({"error": "Email already exists"}), 409
    emp = Employee(
        name=body["name"][:100],
        email=body["email"].lower()[:120],
        department=body["department"][:60],
        role=body["role"][:60],
        status=body.get("status", "Active")[:16],
    )
    db.session.add(emp)
    db.session.commit()
    return jsonify(emp.to_dict()), 201


@bp.delete("/employees/<int:emp_id>")
@login_required
@admin_required
def delete_employee(emp_id):
    emp = db.get_or_404(Employee, emp_id)
    db.session.delete(emp)
    db.session.commit()
    return "", 204


@bp.get("/security/events")
@login_required
@admin_required
def security_events():
    limit = min(max(int(request.args.get("limit", 50)), 1), 500)
    events = SecurityEvent.query.order_by(SecurityEvent.timestamp.desc()).limit(limit).all()
    return jsonify({"data": [e.to_dict() for e in events]})
