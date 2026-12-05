
import shutil
import subprocess


def run_nmap_scan(target):

    nmap_path = shutil.which("nmap")

    if not nmap_path:
        raise FileNotFoundError(
            "Nmap was not found. Install Nmap and check Windows PATH."
        )

    command = [
        nmap_path,
        "-sV",
        "-T3",
        "--top-ports",
        "100",
        "-oX",
        "-",
        target
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=120,
            check=False
        )

    except subprocess.TimeoutExpired:
        raise RuntimeError(
            "The scan took too long and was stopped."
        )

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or "Nmap scanning failed."
        )

    if not result.stdout.strip():
        raise RuntimeError("Nmap did not return scan results.")

    return result.stdout
