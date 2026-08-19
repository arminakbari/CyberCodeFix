import subprocess
import os
import json
import time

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