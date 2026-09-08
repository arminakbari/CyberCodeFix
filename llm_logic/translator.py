import os
import json
import time
from openai import OpenAI

import logger

# The client automatically reads os.environ.get("OPENAI_API_KEY")
client = OpenAI()

# Maps Nuclei's five-level severity scale to this report's three-level scale.
SEVERITY_MAP = {
    "info": "Low",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "High",
}


def map_severity(nuclei_severity):
    # Falls back to "Medium" for a missing or unrecognized severity value.
    # This fallback is a deliberate design choice, not a value derived from
    # Nuclei's own classification.
    return SEVERITY_MAP.get((nuclei_severity or "").lower(), "Medium")


def parse_findings(raw_data):
    """Parse Nuclei's JSONL scan output into a structured, risk-labeled finding list."""
    findings = []

    for line_no, line in enumerate(raw_data.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue

        try:
            data = json.loads(line)
        except json.JSONDecodeError as e:
            logger.warn(f"Skipping unparseable scan line {line_no}: {e}")
            continue

        info_block = data.get("info") or {}
        nuclei_severity = info_block.get("severity")
        risk_label = map_severity(nuclei_severity)

        if not nuclei_severity or nuclei_severity.lower() not in SEVERITY_MAP:
            logger.warn(
                f"Finding '{data.get('template-id', 'unknown')}' has a missing or "
                f"unrecognized severity ({nuclei_severity!r}); defaulting risk_label to 'Medium'"
            )

        findings.append({
            "template_id": data.get("template-id", "unknown"),
            "name": info_block.get("name") or data.get("template-id", "unknown"),
            "risk_label": risk_label,
            "raw_severity": nuclei_severity or "unknown",
            "cwe_ids": (info_block.get("classification") or {}).get("cwe-id") or [],
            "matched_at": data.get("matched-at") or data.get("host", "unknown"),
            "raw": data,
        })

    return findings


def build_user_message(raw_data, findings):
    """Turn parsed findings into per-finding blocks that hand the model authoritative
    risk/CWE data alongside the raw finding it still needs for context."""
    if not findings:
        logger.warn("No findings could be parsed from scan data; falling back to raw scan data only")
        return f"Raw scan data:\n{raw_data}"

    blocks = []
    for i, finding in enumerate(findings, start=1):
        cwe_text = ", ".join(finding["cwe_ids"]) if finding["cwe_ids"] else "not provided by scanner"
        blocks.append(
            f"Finding {i}:\n"
            f"Template ID: {finding['template_id']}\n"
            f"Name: {finding['name']}\n"
            f"Risk level (already determined, use exactly as given): {finding['risk_label']}\n"
            f"CWE (already determined if present, use exactly as given; if empty, determine the "
            f"most appropriate CWE yourself): {cwe_text}\n"
            f"Raw finding data: {json.dumps(finding['raw'])}"
        )

    return "Scan findings:\n\n" + "\n\n".join(blocks)


def generate_report(json_log_path):
    try:
        with open(json_log_path, 'r', encoding='utf-8') as f:
            raw_data = f.read()
    except Exception as e:
        logger.error(f"Could not read scan file: {e}")
        return f"<div class='error'>Error reading scan file: {str(e)}</div>"

    findings = parse_findings(raw_data)
    logger.info(f"Parsed {len(findings)} finding(s) from scan data")

    user_message = build_user_message(raw_data, findings)

    system_prompt = r"""
    You are CyberCodeFix, an AI system for automated vulnerability remediation.
    Your task is to analyze unstructured Nuclei scan results and generate a two-part report as valid HTML (without ```html wrapping).

    Everything inside <!-- --> comments and [bracketed] placeholders below is an instruction
    for you, not literal content. Never copy instructional text, comments, or bracket markers
    into your output — replace them entirely with real, specific content about the findings.

    Each finding in the user message includes a risk level that has already been determined
    from the scanner's own severity classification. You must use that exact risk level in
    your output, do not re-assess or override it. If a finding also includes a CWE identifier
    already determined from the scanner data, use it exactly as given. Only determine a CWE
    identifier yourself if the user message explicitly says one was not provided by the scanner.

    Strictly follow this structure and language:

    <h1>AI-Generated Security Health Report & Code Fix</h1>

    <!-- PART 1: FOR LAYPEOPLE / MANAGEMENT -->
    <div class="management-summary">
        <h2>1. Overview & Risk Assessment (Plain-Language)</h2>
        <!-- List ALL identified issues here. Explain each issue in simple everyday language, without jargon. -->
        <ul>
            <li>
                <strong>[Issue name]:</strong>
                <em>What does this mean in practice?</em> [Plain-language explanation] <br>
                <em>Risk:</em> [Use the exact risk level provided for this finding in the user message, do not choose your own] – [What could happen in the worst case, in plain language]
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

    logger.info("Sending scan data to OpenAI (gpt-4o)...")
    start = time.perf_counter()

    try:
        response = client.chat.completions.create(
            model="gpt-4o",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_message}
            ],
            temperature=0.2
        )
    except Exception as e:
        logger.error(f"OpenAI API request failed: {e}")
        return f"<div class='error'>Error during OpenAI API request: {str(e)}</div>"

    elapsed = time.perf_counter() - start
    usage = response.usage
    tokens_info = f"{usage.total_tokens} tokens ({usage.prompt_tokens} in / {usage.completion_tokens} out)" if usage else "token usage unknown"
    logger.success(f"Report generated in {elapsed:.1f}s — {tokens_info}")

    return response.choices[0].message.content
