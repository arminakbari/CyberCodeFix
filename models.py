"""
models.py - Database models for user accounts and scan history.

Uses Flask-SQLAlchemy (SQLite file, appropriate for a prototype) and
Flask-Login's UserMixin for session integration.

Design note: Scan stores the generated report HTML itself, not a rendered
PDF. The PDF is regenerated on-demand from this stored HTML when a user
downloads it from their history, re-using the exact same xhtml2pdf
conversion already used by the live /export_pdf route. This avoids storing
duplicate binary blobs and keeps the PDF-generation logic in one place.
"""

from datetime import datetime

from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    scans = db.relationship("Scan", backref="user", lazy=True, cascade="all, delete-orphan")

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Scan(db.Model):
    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    target_url = db.Column(db.String(2048), nullable=False)
    report_html = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
