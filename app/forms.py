from flask_wtf import FlaskForm
from wtforms import PasswordField, SelectField, StringField
from wtforms.validators import Email, EqualTo, Length, Regexp, ValidationError, DataRequired

from .models import User

DEPARTMENTS = ["Engineering", "Security", "DevOps", "Finance", "HR", "Sales", "Support"]
STATUSES = ["Active", "On Leave", "Inactive"]

PASSWORD_POLICY = Regexp(
    r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{10,}$",
    message="Min 10 chars with upper, lower, digit and symbol.",
)


class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired(), Length(max=64)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])


class RegisterForm(FlaskForm):
    username = StringField(
        "Username",
        validators=[DataRequired(), Length(3, 64), Regexp(r"^[A-Za-z0-9_.]+$", message="Letters, digits, _ and . only")],
    )
    email = StringField("Email", validators=[DataRequired(), Email(check_deliverability=False), Length(max=120)])
    password = PasswordField("Password", validators=[DataRequired(), PASSWORD_POLICY])
    confirm_password = PasswordField("Confirm password", validators=[EqualTo("password", "Passwords must match")])

    def validate_username(self, field):
        if User.query.filter_by(username=field.data).first():
            raise ValidationError("Username already taken.")

    def validate_email(self, field):
        if User.query.filter_by(email=field.data.lower()).first():
            raise ValidationError("Email already registered.")


class EmployeeForm(FlaskForm):
    name = StringField("Full name", validators=[DataRequired(), Length(max=100)])
    email = StringField("Email", validators=[DataRequired(), Email(check_deliverability=False), Length(max=120)])
    department = SelectField("Department", choices=DEPARTMENTS)
    role = StringField("Job title", validators=[DataRequired(), Length(max=60)])
    status = SelectField("Status", choices=STATUSES)
