import os
from openai import OpenAI

# The client automatically reads os.environ.get("OPENAI_API_KEY")
client = OpenAI()

def generate_report(json_log_path):
    try:
        with open(json_log_path, 'r', encoding='utf-8') as f:
            raw_data = f.read()
    except Exception as e:
        return f"<div class='error'>Error reading scan file: {str(e)}</div>"

    system_prompt = r"""
    You are CyberCodeFix, an AI system for automated vulnerability remediation.
    Your task is to analyze unstructured Nuclei scan results and generate a two-part report as valid HTML (without ```html wrapping).

    Strictly follow this structure and language:

    <h1>AI-Generated Security Health Report & Code Fix</h1>

    <!-- PART 1: FOR LAYPEOPLE / MANAGEMENT -->
    <div class="management-summary">
        <h2>1. Overview & Risk Assessment (Plain-Language)</h2>
        <p>List ALL identified issues here. Explain each issue in simple everyday language, without jargon.</p>
        <ul>
            <li>
                <strong>[Issue name]:</strong>
                <em>What does this mean in practice?</em> [Plain-language explanation] <br>
                <em>Risk:</em> [Low / Medium / High] – [What could happen in the worst case?]
            </li>
        </ul>
    </div>

    <hr>

    <!-- PART 2: FOR IT & DEVELOPERS -->
    <div class="technical-fixes">
        <h2>2. Technical Details & Code Fixes (For IT / Developers)</h2>
        <p>Pass this section directly to your development team or system administrators.</p>

        <!-- Offer a concrete fix for every vulnerability -->
        <h3>[Vulnerability name]</h3>
        <p><strong>CWE / Category:</strong> [e.g. CWE-200 / Misconfiguration]</p>
        <p><strong>Recommended action:</strong> [Short technical description]</p>
        <pre><code>
        <!-- Insert the exact, validated code patch here (Nginx, Java, Node.js, etc.) -->
        </code></pre>
    </div>
    """

    try:
        response = client.chat.completions.create(
            model="gpt-4o",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": f"Raw scan data:\n{raw_data}"}
            ],
            temperature=0.2
        )
        return response.choices[0].message.content
    except Exception as e:
        return f"<div class='error'>Error during OpenAI API request: {str(e)}</div>"