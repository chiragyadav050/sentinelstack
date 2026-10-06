from functools import wraps

from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy import func

from .extensions import db
from .forms import EmployeeForm
from .models import Employee, SecurityEvent
from .pipeline import load_pipeline_summary

bp = Blueprint("main", __name__)

ATTACK_TYPES = ("SQL_INJECTION", "XSS", "PATH_TRAVERSAL")


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            abort(403)
        return view(*args, **kwargs)

    return wrapped


@bp.route("/")
@login_required
def dashboard():
    by_dept = dict(
        db.session.query(Employee.department, func.count(Employee.id)).group_by(Employee.department).all()
    )
    stats = {
        "employees": Employee.query.count(),
        "active": Employee.query.filter_by(status="Active").count(),
        "attacks_blocked": SecurityEvent.query.filter(SecurityEvent.event_type.in_(ATTACK_TYPES)).count(),
        "login_failures": SecurityEvent.query.filter_by(event_type="LOGIN_FAILURE").count(),
    }
    recent = Employee.query.order_by(Employee.created_at.desc()).limit(5).all()
    return render_template(
        "dashboard.html", stats=stats, by_dept=by_dept, recent=recent, pipeline=load_pipeline_summary()
    )


@bp.route("/employees")
@login_required
def employees():
    q = request.args.get("q", "").strip()
    query = Employee.query
    if q:
        like = f"%{q}%"  # bound parameter - SQLAlchemy escapes it, no string concatenation
        query = query.filter(Employee.name.ilike(like) | Employee.department.ilike(like) | Employee.role.ilike(like))
    return render_template("employees/list.html", employees=query.order_by(Employee.name).all(), q=q)


@bp.route("/employees/new", methods=["GET", "POST"])
@login_required
def employee_create():
    form = EmployeeForm()
    if form.validate_on_submit():
        if Employee.query.filter_by(email=form.email.data.lower()).first():
            flash("An employee with that email already exists.", "danger")
        else:
            emp = Employee()
            form.populate_obj(emp)
            emp.email = emp.email.lower()
            db.session.add(emp)
            db.session.commit()
            flash(f"Employee {emp.name} added.", "success")
            return redirect(url_for("main.employees"))
    return render_template("employees/form.html", form=form, title="Add employee")


@bp.route("/employees/<int:emp_id>/edit", methods=["GET", "POST"])
@login_required
def employee_edit(emp_id):
    emp = db.get_or_404(Employee, emp_id)
    form = EmployeeForm(obj=emp)
    if form.validate_on_submit():
        form.populate_obj(emp)
        emp.email = emp.email.lower()
        db.session.commit()
        flash("Employee updated.", "success")
        return redirect(url_for("main.employees"))
    return render_template("employees/form.html", form=form, title=f"Edit {emp.name}")


@bp.route("/employees/<int:emp_id>/delete", methods=["POST"])
@login_required
@admin_required
def employee_delete(emp_id):
    emp = db.get_or_404(Employee, emp_id)
    db.session.delete(emp)
    db.session.commit()
    flash("Employee removed.", "info")
    return redirect(url_for("main.employees"))


@bp.route("/security")
@login_required
@admin_required
def security_center():
    counts = dict(
        db.session.query(SecurityEvent.event_type, func.count(SecurityEvent.id)).group_by(SecurityEvent.event_type).all()
    )
    severity = dict(
        db.session.query(SecurityEvent.severity, func.count(SecurityEvent.id)).group_by(SecurityEvent.severity).all()
    )
    top_ips = (
        db.session.query(SecurityEvent.source_ip, func.count(SecurityEvent.id).label("n"))
        .filter(SecurityEvent.event_type.in_(ATTACK_TYPES + ("LOGIN_FAILURE", "ACCOUNT_LOCKOUT")))
        .group_by(SecurityEvent.source_ip)
        .order_by(func.count(SecurityEvent.id).desc())
        .limit(5)
        .all()
    )
    events = SecurityEvent.query.order_by(SecurityEvent.timestamp.desc()).limit(12).all()
    timeline = _hourly_timeline()
    alerting = {"count": severity.get("HIGH", 0), "webhook": bool(current_app.config["ALERT_WEBHOOK_URL"])}
    return render_template(
        "security/center.html", counts=counts, severity=severity, top_ips=top_ips, events=events,
        timeline=timeline, alerting=alerting,
    )


def _hourly_timeline():
    """Threat events per hour for the last 12 hours (computed in Python to stay DB-agnostic)."""
    from datetime import datetime, timedelta

    now = datetime.utcnow().replace(minute=0, second=0, microsecond=0)
    start = now - timedelta(hours=11)
    buckets = {start + timedelta(hours=i): {"attacks": 0, "logins": 0} for i in range(12)}
    rows = SecurityEvent.query.filter(SecurityEvent.timestamp >= start).all()
    for ev in rows:
        key = ev.timestamp.replace(minute=0, second=0, microsecond=0)
        if key in buckets:
            if ev.event_type in ATTACK_TYPES:
                buckets[key]["attacks"] += 1
            elif ev.event_type in ("LOGIN_FAILURE", "ACCOUNT_LOCKOUT"):
                buckets[key]["logins"] += 1
    return {
        "labels": [k.strftime("%H:00") for k in buckets],
        "attacks": [v["attacks"] for v in buckets.values()],
        "logins": [v["logins"] for v in buckets.values()],
    }


@bp.route("/pipeline")
@login_required
def pipeline():
    return render_template("pipeline.html", pipeline=load_pipeline_summary())


@bp.route("/healthz")
def healthz():
    try:
        db.session.execute(db.text("SELECT 1"))
        return {"status": "ok", "version": current_app.config["APP_VERSION"]}
    except Exception:  # noqa: BLE001 - health endpoint must never raise
        return {"status": "degraded"}, 503
