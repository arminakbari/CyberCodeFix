import sys
import os
from io import BytesIO

# Makes the project root importable regardless of where this script is launched from
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dotenv import load_dotenv
load_dotenv()

from flask import Flask, request, render_template, send_file
from xhtml2pdf import pisa
from scanners.scanners import run_nuclei_scan
from llm_logic.translator import generate_report

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

app = Flask(__name__)

@app.route('/')
def home():
    # Renders your new polished dark-mode home dashboard UI
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    url = request.form['url']
    # Saves results cleanly inside the scanners directory
    output_path = os.path.join(BASE_DIR, "scanners", "temp.json")

    print(f"[+] Launching target security scan against: {url}")
    run_nuclei_scan(url, output_path)

    print("[+] Processing JSON payload via OpenAI...")
    report_content = generate_report(output_path)

    # Passes data to the results page layout view
    return render_template('report.html', url=url, report=report_content)

@app.route('/export_pdf', methods=['POST'])
def export_pdf():
    # Retrieves the generated HTML report from the form
    report_html = request.form.get('report_html', '')

    # Creates an in-memory buffer for the PDF
    pdf_buffer = BytesIO()

    # Converts the HTML directly into a PDF
    pisa_status = pisa.CreatePDF(report_html, dest=pdf_buffer)

    if pisa_status.err:
        return "Error generating PDF", 500

    pdf_buffer.seek(0)

    # Returns the file as a direct download to the browser
    return send_file(
        pdf_buffer,
        mimetype='application/pdf',
        as_attachment=True,
        download_name='CyberCodeFix_Report.pdf'
    )

if __name__ == '__main__':
    # Runs the server locally on port 5000
    app.run(debug=True, port=5000)