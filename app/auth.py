from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user

from .extensions import db
from .forms import LoginForm, RegisterForm
from .models import User
from .security.bruteforce import is_locked
from .security.events import client_ip, record_event

bp = Blueprint("auth", __name__)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    form = LoginForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        if is_locked(username, client_ip()):
            record_event("ACCOUNT_LOCKOUT", "HIGH", "Login attempted while locked out", username, blocked=True)
            flash("Too many failed attempts. Account temporarily locked.", "danger")
            return render_template("auth/login.html", form=form), 429

        user = User.query.filter_by(username=username).first()
        if user and user.check_password(form.password.data):
            login_user(user)
            record_event("LOGIN_SUCCESS", "INFO", "User authenticated", username)
            next_url = request.args.get("next")
            # Only allow relative redirects (open-redirect protection)
            if not next_url or not next_url.startswith("/") or next_url.startswith("//"):
                next_url = url_for("main.dashboard")
            return redirect(next_url)

        record_event("LOGIN_FAILURE", "MEDIUM", "Invalid credentials", username)
        flash("Invalid username or password.", "danger")
    return render_template("auth/login.html", form=form)


@bp.route("/register", methods=["GET", "POST"])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        user = User(username=form.username.data, email=form.email.data.lower())
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()
        record_event("USER_REGISTERED", "INFO", "New account created", user.username)
        flash("Account created. Please sign in.", "success")
        return redirect(url_for("auth.login"))
    return render_template("auth/register.html", form=form)


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    flash("Signed out.", "info")
    return redirect(url_for("auth.login"))
