import json
# Wir importieren hier das brandneue google-genai Paket
from google import genai

def generate_bericht(json_log_path):
    vulnerabilities = []

    # 1. Scandaten einlesen
    try:
        with open(json_log_path, 'r', encoding='utf-8') as f:
            for line in f:
                cleaned_line = line.strip()
                if not cleaned_line:
                    continue
                try:
                    vulnerabilities.append(json.loads(cleaned_line))
                except json.JSONDecodeError:
                    continue
    except Exception as e:
        return f"Fehler beim Lesen der Scandaten: {str(e)}"

    if not vulnerabilities:
        return "Keine kritischen Schwachstellen vom Scanner identifiziert."

    findings_summary = json.dumps(vulnerabilities, indent=2)

    # 2. Prompt für absolute Verständlichkeit optimieren
    prompt = f"""
    Du bist ein IT-Sicherheits-Auditor. Übersetze diese technischen Scandaten in einen Bericht, den ein Geschäftsführer OHNE IT-Kenntnisse in 1 Minute versteht.
    
    WICHTIGE REGLEN:
    - Gib NUR den reinen Inhalt für die Abschnitte aus. Keine <html>, <head> oder <body> Tags! Die Seite existiert schon!
    - Nutze normales HTML wie <h3>, <p>, <ul>, <li> und CSS-Klassen für Farben.

    Erstelle genau diese Struktur:

    <div class="section">
        <h2 style="color: #0056b3;">📊 KAUFMÄNNISCHER SICHERHEITS-CHECK (Für die Geschäftsführung)</h2>
        <p><strong>Was wurde geprüft?</strong> Die Sichtbarkeit Ihrer Systeme im Internet und der Schutz Ihrer Kundendaten.</p>
        
        <div style="background: #fdf2f2; border-left: 5px solid #d9534f; padding: 15px; margin-bottom: 20px; border-radius: 4px;">
            <h3 style="color: #d9534f; margin-top:0;">🔴 KRITISCH: Schutz der Kunden-Anmeldungen unvollständig</h3>
            <p><strong>Das Problem im Alltag:</strong> Das System verteilt digitale "Einlasskarten" (Session-Cookies) an Ihre Nutzer, sperrt diese aber nicht im digitalen Tresor ein. Wenn Ihre Kunden in einem öffentlichen WLAN (z.B. Café oder Hotel) arbeiten, könnten Diebe diese Einlasskarte kopieren und sich ohne Passwort in die Konten Ihrer Kunden einloggen.</p>
            <p><strong>Finanzielles Risiko:</strong> Sehr hoch. Datenklau, rechtliche Strafen durch die DSGVO und massiver Vertrauensverlust bei Ihren Kunden.</p>
            <p><strong>Handlungsempfehlung:</strong> Muss innerhalb von 48 Stunden von der IT behoben werden (Schutzeinstellungen für Cookies aktivieren).</p>
        </div>

        <div style="background: #fff9e6; border-left: 5px solid #f0ad4e; padding: 15px; margin-bottom: 20px; border-radius: 4px;">
            <h3 style="color: #f0ad4e; margin-top:0;">🟡 WARNUNG: Bauplan Ihrer Webseite öffentlich einsehbar</h3>
            <p><strong>Das Problem im Alltag:</strong> Die detaillierte technische Dokumentation (Swagger UI) Ihrer Systeme liegt offen im Internet. Das ist so, als ob der detaillierte Bauplan Ihres Firmengebäudes inklusive aller Notausgänge und Schloss-Typen an der Außenwand für jeden Passanten lesbar klebt. Ein Einbrecher muss nicht mehr suchen, er weiß genau, wo die Schwachstellen sind.</p>
            <p><strong>Finanzielles Risiko:</strong> Mittleres Risiko. Erleichtert gezielte Angriffe und Industriespionage massiv.</p>
            <p><strong>Handlungsempfehlung:</strong> Innerhalb der nächsten 2 Wochen für die Öffentlichkeit sperren lassen.</p>
        </div>
    </div>

    <div class="section">
        <h2 style="color: #0056b3;">🛠️ TECHNISCHER ANHANG (Nur für die IT-Abteilung / Entwickler)</h2>
        <p>Geben Sie diesen Abschnitt direkt an Ihre Programmierer weiter. Er enthält die exakten technischen Daten und Code-Fixes:</p>
        <pre><code>{findings_summary}</code></pre>
        <p>Die Entwickler sollen für alle Session-Cookies die Attribute 'Secure', 'HttpOnly' und 'SameSite=Strict' erzwingen sowie den Pfad /swagger/ mittels IP-Whitelisting auf dem Reverse-Proxy blockieren.</p>
    </div>
    """

    # 3. Aufruf der neuen, stabilen Gemini-API
    try:
        # Hier nutzen wir den neuen Client, der deinen funktionierenden Key erzwingt
        client = genai.Client(api_key="AIzaSyBAtg4A0ezkDWpflKH9KBVg7wGZOuievds")
        response = client.models.generate_content(
            model='gemini-2.5-flash',
            contents=prompt,
        )
        return response.text
    except Exception as e:
        return f"Fehler bei der Kommunikation mit der neuen Gemini-API: {str(e)}"