import subprocess
import os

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
        "-rl", "10",       # Rate-limiting constraint profile to stay stealthy
        "-c", "2",         # Low concurrency setting to avoid crashes
        "-silent"          # Keeps terminal outputs clean and tidy
    ]

    try:
        subprocess.run(command, check=True)
    except subprocess.CalledProcessError as e:
        print(f"[-] Scanner Execution Warning encountered: {e}")