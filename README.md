# CyberCodeFix – An LLM-Based Framework for Automated Translation of Security Scan Results Into Validated Code Fixes for SMEs

CyberCodeFix is a prototype web application built for a bachelor thesis. It closes the gap between *finding* vulnerabilities and *understanding what to do about them*: it runs an automated vulnerability scan against a target URL, then uses a large language model (LLM) to translate the raw, technical scan output into a two-part report — a plain-language summary for management and concrete, validated code fixes for developers.

## How it works

1. A user submits a target URL through the web dashboard.
2. The Flask backend runs a [Nuclei](https://github.com/projectdiscovery/nuclei) scan against the target, targeting common misconfigurations (exposed Swagger/API docs, insecure cookie flags, XSS, config exposures).
3. The raw scan output (JSON Lines) is passed to an OpenAI model (`gpt-4o`) together with a structured prompt.
4. The model returns an HTML report split into:
   - **Management summary** — each finding explained in plain language with a risk rating.
   - **Technical fixes** — CWE category, recommended action, and a code patch per finding.
5. The report is rendered in the browser and can be downloaded as a PDF.

## Tech stack

- **Backend:** Python, Flask
- **Scanning:** [Nuclei](https://github.com/projectdiscovery/nuclei) (external binary, invoked as a subprocess)
- **Intelligence:** OpenAI API (`gpt-4o`)
- **PDF export:** xhtml2pdf
- **Frontend:** Jinja2 templates + Tailwind CSS (CDN build)

## Project structure

```
CyberCodeFix/
├── src/
│   ├── app.py                # Flask routes: /, /scan, /export_pdf
│   └── templates/
│       ├── index.html        # Scan submission form
│       └── report.html       # Rendered report + PDF export button
├── scanners/
│   └── scanners.py           # Wraps the Nuclei subprocess call
├── llm_logic/
│   └── translator.py         # Builds the prompt and calls the OpenAI API
├── requirements.txt
└── .env.example
```

## Setup

### Prerequisites

- Python 3.10+
- [Nuclei](https://github.com/projectdiscovery/nuclei) installed and either on your `PATH`, or its location set via `NUCLEI_PATH`
- An OpenAI API key

### Installation

```bash
git clone https://github.com/arminakbari/CyberCodeFix.git
cd CyberCodeFix
python -m venv venv
source venv/bin/activate   # on Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### Configuration

Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
```

| Variable | Required | Description |
|---|---|---|
| `OPENAI_API_KEY` | Yes | Your OpenAI API key. |
| `NUCLEI_PATH` | No | Path to the Nuclei binary, if it's not already on your `PATH`. |

### Running

```bash
python src/app.py
```

The app runs at `http://localhost:5000`.

## Known limitations

This is a bachelor thesis prototype, not a production-ready tool:

- The `/scan` endpoint accepts any user-supplied URL and scans it server-side with no allow-listing, authentication, or rate limiting — it should not be exposed on the public internet as-is.
- The generated report is rendered with `| safe` (raw HTML), and `/export_pdf` accepts arbitrary HTML for PDF conversion — both should be hardened (sanitization / stricter validation) before any production use.
- The Flask development server runs with `debug=True`, which must never be enabled outside local development.

## Thesis context

This repository accompanies a bachelor thesis on AI-based automated vulnerability remediation.

**Author:** Armin Akbari (Student ID 2211659)