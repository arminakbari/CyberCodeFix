import subprocess
import os
import json
import time
import tempfile

import logger


def run_nuclei_scan(url, output_file):
    # Ensure the scanners directory exists before writing logs
    os.makedirs(os.path.dirname(output_file), exist_ok=True)

    # Falls back to "nuclei" on PATH; override via NUCLEI_PATH env var if installed elsewhere
    nuclei_path = os.environ.get("NUCLEI_PATH", "nuclei")

    command = [
        nuclei_path,
        "-u", url,
        "-jsonl",
        "-o", output_file,
        # Targets standard configuration exposures, swagger APIs, and session cookies
        "-tags", "swagger,config,cookie,xss",
        "-rl", "150",       # nuclei's own default requests/second
        "-c", "25",         # nuclei's own default template concurrency
        "-stats", "-si", "5",  # emit a progress update every 5s so a scan never looks stuck
        "-silent"           # suppress the banner; findings still stream to stdout as raw JSON
    ]

    logger.info(f"nuclei command: {' '.join(command)}")
    start = time.perf_counter()

    try:
        process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1
        )
    except FileNotFoundError:
        logger.error(
            f"Could not find the nuclei binary ('{nuclei_path}'). "
            f"Install nuclei and add it to PATH, or set NUCLEI_PATH in .env."
        )
        return

    # Findings are already written to output_file via -o, so drop that raw per-finding
    # JSON here and only surface nuclei's periodic -stats progress updates.
    for line in process.stdout:
        line = line.strip()
        if not line:
            continue

        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            logger.info(f"nuclei: {line}")
            continue

        if isinstance(data, dict) and "rps" in data:
            logger.step(
                f"progress: {data.get('requests', '?')} requests · "
                f"{data.get('matched', 0)} matched · {data.get('rps', '?')} rps · "
                f"{data.get('duration', '?')} elapsed"
            )
        # else: it's a raw finding JSON — already saved to output_file, skip to reduce noise

    process.wait()

    if process.returncode != 0:
        logger.error(f"Scanner exited with code {process.returncode}")
        return

    elapsed = time.perf_counter() - start

    findings = 0
    if os.path.exists(output_file):
        with open(output_file, "r", encoding="utf-8") as f:
            findings = sum(1 for line in f if line.strip())

    if findings:
        logger.success(f"Scan finished in {elapsed:.1f}s — {findings} finding(s) written to {output_file}")
    else:
        logger.warn(f"Scan finished in {elapsed:.1f}s — no findings detected")


def detect_technology(url, timeout_seconds=30):
    """Runs a separate, lightweight Nuclei pass using its technology-fingerprinting
    templates (tag: tech, e.g. http/technologies/tech-detect.yaml's Wappalyzer-style
    matchers) to identify the scanned target's stack. This is informational context for
    the report generator, not a vulnerability finding — it is fully independent of the
    -tags swagger,config,cookie,xss scan and its output file.

    Returns a detected technology string (e.g. "next.js", "python"), or None if nothing
    meaningful was identified, nuclei isn't available, or detection didn't finish in time.
    Never raises — a failed or inconclusive detection must not block the rest of the flow.
    """
    nuclei_path = os.environ.get("NUCLEI_PATH", "nuclei")

    with tempfile.TemporaryDirectory() as tmp_dir:
        output_file = os.path.join(tmp_dir, "tech.jsonl")
        command = [
            nuclei_path,
            "-u", url,
            "-jsonl",
            "-o", output_file,
            "-tags", "tech",
            "-timeout", "3",   # short per-request timeout: fingerprinting, not crawling
            "-rl", "150",
            "-c", "25",
            "-silent",
        ]

        logger.info(f"nuclei tech-detection command: {' '.join(command)}")

        try:
            subprocess.run(
                command,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout_seconds,
            )
        except FileNotFoundError:
            logger.warn(
                f"Could not find the nuclei binary ('{nuclei_path}') for technology "
                f"detection; skipping."
            )
            return None
        except subprocess.TimeoutExpired:
            logger.warn(f"Technology detection did not finish within {timeout_seconds}s; skipping.")
            return None

        if not os.path.exists(output_file):
            return None

        technologies = []
        try:
            with open(output_file, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    name = data.get("matcher-name") or (data.get("info") or {}).get("name")
                    if name and name not in technologies:
                        technologies.append(name)
        except Exception as e:
            logger.warn(f"Could not parse technology detection output: {e}")
            return None

    if not technologies:
        logger.info("No target technology detected")
        return None

    detected = ", ".join(technologies)
    logger.info(f"Detected target technology: {detected}")
    return detected