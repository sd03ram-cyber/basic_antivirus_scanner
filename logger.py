"""
Logger module for the Basic Antivirus Scanner.

Handles append-only writing of events to a scan log file, creating the target directory
if needed. It also formats scan results into clear ASCII summary blocks to print
to the console and log files.
"""

import os
from typing import List, Dict, Any

# Internal project imports
from config import LOG_FILE_PATH
from utils import get_timestamp

def log_event(message: str) -> None:
    """
    Appends a timestamped message line to the central log file.

    Automatically handles creating the logs folder structure if it does not exist.

    Args:
        message (str): The string message to append to the log.
    """
    log_dir = os.path.dirname(LOG_FILE_PATH)
    if log_dir and not os.path.exists(log_dir):
        os.makedirs(log_dir, exist_ok=True)

    timestamp = get_timestamp()
    try:
        with open(LOG_FILE_PATH, "a", encoding="utf-8") as f:
            f.write(f"[{timestamp}] {message}\n")
    except IOError as e:
        print(f"[ERROR] Failed to write to log file: {e}")

def log_scan_summary(results: List[Dict[str, Any]], duration: float, quarantined_count: int) -> None:
    """
    Computes summary statistics of a scan, prints them in an ASCII box, and logs them.

    Args:
        results (List[Dict[str, Any]]): List of file scan results from scanner.py.
        duration (float): Time duration of the scan in seconds.
        quarantined_count (int): How many flagged files were successfully quarantined.
    """
    total_files = len(results)
    flagged_count = sum(1 for r in results if r.get("status") == "malicious")
    clean_count = total_files - flagged_count

    # Prepare summary layout
    summary_lines = [
        "=========================================",
        "           SCAN SUMMARY REPORT           ",
        "=========================================",
        f"  Total Files Scanned : {total_files}",
        f"  Clean Files         : {clean_count}",
        f"  Flagged (Malicious) : {flagged_count}",
        f"  Quarantined Files   : {quarantined_count}",
        f"  Scan Duration       : {duration:.2f} seconds",
        "========================================="
    ]
    summary_block = "\n".join(summary_lines)

    # Output report to console
    print("\n" + summary_block + "\n")

    # Record scan execution in log file
    log_event("Scan execution completed.")
    for line in summary_lines:
        log_event(line)

    # Log individual positive detections for traceability
    for r in results:
        if r.get("status") == "malicious":
            log_event(
                f"[FLAGGED] File: {r['filepath']} | Hash: {r['hash']} | "
                f"Signature: {r['label']}"
            )
