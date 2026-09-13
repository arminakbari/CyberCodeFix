import sys
import os
import time
from io import BytesIO
from pathlib import Path

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
load_dotenv()

from flask import Flask, request, render_template, send_file
from flask_login import LoginManager, current_user
from xhtml2pdf import pisa
from scanners.scanners import run_nuclei_scan, detect_technology
from llm_logic.translator import generate_report
from models import db, User, Scan
from auth import auth_bp
import logger

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

app = Flask(__name__)

app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-only-change-me')
db_path = (Path(BASE_DIR) / 'cybercodefix.db').as_posix()
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{db_path}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'auth.login'

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

app.register_blueprint(auth_bp)

with app.app_context():
    db.create_all()


@app.route('/')
def home():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    url = request.form['url']
    output_path = os.path.join(BASE_DIR, "scanners", "temp.json")

    logger.banner(f"New scan request: {url}")
    start = time.perf_counter()

    logger.step("Running nuclei scan...")
    run_nuclei_scan(url, output_path)

    logger.step("Detecting target technology...")
    detected_technology = detect_technology(url)

    logger.step("Generating AI report...")
    report_content = generate_report(output_path, detected_technology=detected_technology)

    elapsed = time.perf_counter() - start
    logger.success(f"Request complete in {elapsed:.1f}s\n")

    if current_user.is_authenticated:
        scan_record = Scan(user_id=current_user.id, target_url=url, report_html=report_content)
        db.session.add(scan_record)
        db.session.commit()
        logger.info(f"Scan saved to history for user '{current_user.username}'")

    return render_template('report.html', url=url, report=report_content)

@app.route('/export_pdf', methods=['POST'])
def export_pdf():
    logger.step("Exporting report as PDF...")
    report_html = request.form.get('report_html', '')
    pdf_buffer = BytesIO()
    pisa_status = pisa.CreatePDF(report_html, dest=pdf_buffer)

    if pisa_status.err:
        logger.error("PDF generation failed")
        return "Error generating PDF", 500

    pdf_buffer.seek(0)
    logger.success("PDF ready for download")

    return send_file(
        pdf_buffer,
        mimetype='application/pdf',
        as_attachment=True,
        download_name='CyberCodeFix_Report.pdf'
    )

if __name__ == '__main__':
    if os.environ.get('WERKZEUG_RUN_MAIN') != 'true':
        logger.banner("CyberCodeFix")
        logger.info(f"Nuclei path: {os.environ.get('NUCLEI_PATH', 'nuclei (on PATH)')}")
        logger.info(f"OpenAI key loaded: {'yes' if os.environ.get('OPENAI_API_KEY') else 'NO — set it in .env'}")
        logger.success("Server starting at http://127.0.0.1:5000\n")

    app.run(debug=True, port=5000)
