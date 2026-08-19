"""
auth.py - Registration, login, logout, and scan history routes.
"""

from io import BytesIO

from flask import Blueprint, render_template, request, redirect, url_for, flash, send_file
from flask_login import login_user, logout_user, login_required, current_user
from xhtml2pdf import pisa

from models import db, User, Scan

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("home"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if len(username) < 3 or len(password) < 8:
            flash("Username must be at least 3 characters and password at least 8.")
            return render_template("register.html")

        if User.query.filter_by(username=username).first():
            flash("That username is already taken.")
            return render_template("register.html")

        user = User(username=username)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        login_user(user)
        return redirect(url_for("home"))

    return render_template("register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("home"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()
        if user is None or not user.check_password(password):
            flash("Invalid username or password.")
            return render_template("login.html")

        login_user(user)
        return redirect(url_for("home"))

    return render_template("login.html")


@auth_bp.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("home"))


@auth_bp.route("/history")
@login_required
def history():
    scans = (
        Scan.query.filter_by(user_id=current_user.id)
        .order_by(Scan.created_at.desc())
        .all()
    )
    return render_template("history.html", scans=scans)


@auth_bp.route("/history/<int:scan_id>/pdf")
@login_required
def history_pdf(scan_id):
    scan = Scan.query.get_or_404(scan_id)

    if scan.user_id != current_user.id:
        return "Not found", 404

    pdf_buffer = BytesIO()
    pisa_status = pisa.CreatePDF(scan.report_html, dest=pdf_buffer)
    if pisa_status.err:
        return "Error generating PDF", 500

    pdf_buffer.seek(0)
    return send_file(
        pdf_buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"CyberCodeFix_Report_{scan.id}.pdf",
    )


@auth_bp.route("/history/<int:scan_id>/view")
@login_required
def history_view(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    if scan.user_id != current_user.id:
        return "Not found", 404
    return render_template("report.html", url=scan.target_url, report=scan.report_html)
