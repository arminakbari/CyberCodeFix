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


def _extract_response_body(raw_finding, max_bytes=6000):
    """Pulls the real HTTP response body Nuclei already captured for a finding.

    Nuclei's -include-rr flag (default true in the installed version) puts the full raw
    request/response pair straight into each finding's own JSON, so no second request to the
    target is needed — this just reads what Nuclei already observed at scan time.

    Only http-flow findings carry an actual raw HTTP response in this field. Nuclei's
    javascript-flow templates (e.g. the cookie-without-httponly/secure checks) put their JS
    return value there instead (e.g. a list of cookie names), which isn't response content to
    quote back to the model — those findings correctly get no body here and fall back to the
    existing technology-aware/agnostic guidance. That's expected, not a bug to "fix" later.
    """
    response = raw_finding.get("response")
    if not isinstance(response, str) or not response.startswith("HTTP/"):
        return None

    parts = response.split("\r\n\r\n", 1)
    if len(parts) != 2:
        return None

    body = parts[1].strip()
    if not body:
        return None

    return body[:max_bytes]


def build_user_message(raw_data, findings, detected_technology=None):
    """Turn parsed findings into per-finding blocks that hand the model authoritative
    risk/CWE data alongside the raw finding it still needs for context.

    detected_technology is separate context about the scanned target's stack (e.g. from a
    technology-fingerprinting scan), not a vulnerability finding — it is never added to
    findings, SEVERITY_MAP, or parse_findings, only surfaced as a standalone line here."""
    tech_line = f"Detected target technology: {detected_technology}\n\n" if detected_technology else ""

    if not findings:
        logger.warn("No findings could be parsed from scan data; falling back to raw scan data only")
        return f"{tech_line}Raw scan data:\n{raw_data}"

    blocks = []
    for i, finding in enumerate(findings, start=1):
        cwe_text = ", ".join(finding["cwe_ids"]) if finding["cwe_ids"] else "not provided by scanner"
        block = (
            f"Finding {i}:\n"
            f"Template ID: {finding['template_id']}\n"
            f"Name: {finding['name']}\n"
            f"Risk level (already determined, use exactly as given): {finding['risk_label']}\n"
            f"CWE (already determined if present, use exactly as given; if empty, determine the "
            f"most appropriate CWE yourself): {cwe_text}\n"
            f"Raw finding data: {json.dumps(finding['raw'])}"
        )

        response_body = _extract_response_body(finding["raw"])
        if response_body:
            block += (
                f"\nRaw HTTP response observed at this URL (trimmed):\n```\n{response_body}\n```"
            )

        blocks.append(block)

    return f"{tech_line}Scan findings:\n\n" + "\n\n".join(blocks)


def generate_report(json_log_path, detected_technology=None):
    try:
        with open(json_log_path, 'r', encoding='utf-8') as f:
            raw_data = f.read()
    except Exception as e:
        logger.error(f"Could not read scan file: {e}")
        return f"<div class='error'>Error reading scan file: {str(e)}</div>"

    findings = parse_findings(raw_data)
    logger.info(f"Parsed {len(findings)} finding(s) from scan data")

    user_message = build_user_message(raw_data, findings, detected_technology)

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

    When a fix is meant to stop an unauthorized user from even knowing a protected resource
    exists (internal API docs, admin routes, or any other endpoint whose existence itself is
    sensitive), have it return 404 Not Found for unauthorized requests rather than 403 Forbidden,
    since a 403 still confirms the resource exists. Use 403 only when confirming existence is
    acceptable and just permission is being denied.

    The user message may include a line stating the target's detected technology. You must not
    assume the target uses any specific web framework, language, or platform (e.g. Nginx, Java,
    Node.js, or anything else) unless that line is present and tells you so directly. Do not let
    any example technology named elsewhere in these instructions influence which stack you write
    the fix for.

    Some findings include a line labeled "Raw HTTP response observed at this URL (trimmed)"
    containing the real content the target returned. When it's present, write the fix so it
    directly references and matches that real content (real element names, real attribute names,
    real structure) instead of a generic or invented example. When it's absent for a finding —
    the response couldn't be captured, or the page is a client-rendered shell with nothing useful
    in it — fall back to the technology-aware or technology-agnostic guidance described above.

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
        <!-- Insert the exact, validated code patch here. If a detected target technology is
        provided in the user message below, write the fix specifically for that technology.
        If no target technology is provided, do NOT invent or guess a specific framework or
        language, instead give the fix as precise, technology-agnostic detail (exact header
        names and values, exact config keys and values, exact attribute names) specific enough
        that a developer in any stack could apply it directly, and only add a short illustrative
        example in a widely-known technology if it genuinely clarifies the fix without implying
        it's the target's actual stack. -->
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
