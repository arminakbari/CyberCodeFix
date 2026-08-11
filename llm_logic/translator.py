import os
from openai import OpenAI

# Der Client liest automatisch os.environ.get("OPENAI_API_KEY")
client = OpenAI()

def generate_bericht(json_log_path):
    try:
        with open(json_log_path, 'r', encoding='utf-8') as f:
            raw_data = f.read()
    except Exception as e:
        return f"<div class='error'>Fehler beim Lesen der Scandatei: {str(e)}</div>"

    system_prompt = r"""
    Du bist CyberCodeFix, ein KI-System für automatisierte Schwachstellenbehebung.
    Deine Aufgabe ist es, unstrukturierte Nuclei-Scanergebnisse zu analysieren und einen zweigeteilten Bericht als valides HTML (ohne ```html Wrappings) zu generieren.

    Halte dich STRIKT an folgende Struktur und Sprache:

    <h1>KI-generierter Sicherheits-Gesundheitsbericht & Code-Fix</h1>

    <!-- TEIL 1: FÜR LAIEN / MANAGEMENT -->
    <div class="management-summary">
        <h2>1. Übersicht & Risikobewertung (Laienverständlich)</h2>
        <p>Führe hier ALLE gefundenen Probleme auf. Erkläre jedes Problem in einfacher Alltagssprache ohne Fachjargon.</p>
        <ul>
            <li>
                <strong>[Name des Problems]:</strong> 
                <em>Was bedeutet das im Alltag?</em> [Erklärung für Laien] <br>
                <em>Risiko:</em> [Gering / Mittel / Hoch] – [Was könnte im schlimmsten Fall passieren?]
            </li>
        </ul>
    </div>

    <hr>

    <!-- TEIL 2: FÜR IT & ENTWICKLER -->
    <div class="technical-fixes">
        <h2>2. Technische Details & Code-Fixes (Für IT / Entwickler)</h2>
        <p>Geben Sie diesen Abschnitt direkt an Ihr Entwicklerteam oder Ihre Systemadministration weiter.</p>

        <!-- Für jede Schwachstelle einen konkreten Fix anbieten -->
        <h3>[Name der Schwachstelle]</h3>
        <p><strong>CWE / Kategorie:</strong> [z.B. CWE-200 / Misconfiguration]</p>
        <p><strong>Handlungsempfehlung:</strong> [Technische Kurzbeschreibung]</p>
        <pre><code>
        <!-- Hier den exakten, validierten Code-Patch (Nginx, Java, Node.js etc.) einfügen -->
        </code></pre>
    </div>
    """

    try:
        response = client.chat.completions.create(
            model="gpt-4o",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": f"Scan-Rohdaten:\n{raw_data}"}
            ],
            temperature=0.2
        )
        return response.choices[0].message.content
    except Exception as e:
        return f"<div class='error'>Fehler bei der OpenAI API-Anfrage: {str(e)}</div>"