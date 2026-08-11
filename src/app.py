import sys
import os

# Absolute path injection: Forces Python to look at your main project directory
sys.path.append(r"C:\Users\armin\IdeaProjects\CyberCodeFix")

from flask import Flask, request, render_template
from scanners.scanners import run_nuclei_scan
from llm_logic.translator import generate_bericht

app = Flask(__name__)

@app.route('/')
def home():
    # Renders your new polished dark-mode home dashboard UI
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    url = request.form['url']
    # Saves results cleanly inside your newly generated scanners directory
    output_path = r"C:\Users\armin\IdeaProjects\CyberCodeFix\scanners\temp.json"

    print(f"[+] Launching target security scan against: {url}")
    run_nuclei_scan(url, output_path)

    print("[+] Processing JSON payload via Gemini AI Engine...")
    bericht_content = generate_bericht(output_path)

    # Passes data to your professional results page layout view
    return render_template('report.html', url=url, bericht=bericht_content)

from io import BytesIO
from flask import render_template, request, send_file, make_response
from xhtml2pdf import pisa
from llm_logic.translator import generate_bericht

# ... deine bestehenden Routes ...

@app.route('/export_pdf', methods=['POST'])
def export_pdf():
    # Holt den generierten HTML-Bericht aus dem Formular/Session
    bericht_html = request.form.get('bericht_html', '')

    # Erstellt einen In-Memory-Speicher-Buffer für die PDF
    pdf_buffer = BytesIO()

    # Konvertiert das HTML direkt in eine PDF
    pisa_status = pisa.CreatePDF(bericht_html, dest=pdf_buffer)

    if pisa_status.err:
        return "Fehler bei der PDF-Generierung", 500

    pdf_buffer.seek(0)

    # Gibt die Datei direkt als Download an den Browser zurück
    return send_file(
        pdf_buffer,
        mimetype='application/pdf',
        as_attachment=True,
        download_name='CyberCodeFix_Report.pdf'
    )

if __name__ == '__main__':
    # Runs the server locally on port 5000
    app.run(debug=True, port=5000)