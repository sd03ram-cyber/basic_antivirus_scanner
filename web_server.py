"""
Lightweight REST API and Static File Web Server for the Basic Antivirus Scanner.

Builds on Python's built-in `http.server` module to run scans in a background thread.
Exposes APIs for triggering/cancelling scans, querying status, managing threat signatures,
restoring files, and viewing scan logs, all with zero external pip library dependencies.
"""

import http.server
import json
import os
import sys
import threading
import time
from typing import Dict, Any

# Adjust path and import internal modules
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
from config import SCAN_FOLDER, LOG_FILE_PATH, BASE_DIR
from signature_db import load_signatures, add_signature, validate_sha256, delete_signature
from scanner import scan_folder
from quarantine import load_manifest, quarantine_file, restore_file, delete_quarantined_file
from logger import log_scan_summary

# Global in-memory scanner state
scan_state: Dict[str, Any] = {
    "status": "idle",          # "idle", "scanning", "completed", "stopped", "error"
    "current_file": "",
    "scanned_count": 0,
    "flagged_count": 0,
    "total_files": 0,
    "results": [],
    "cancel_requested": False,
    "duration": 0.0,
    "quarantined_count": 0
}

state_lock = threading.Lock()

def bg_scan_worker(folder_path: str, auto_quarantine: bool) -> None:
    """
    Background worker thread function. Runs the file scan loop, updating
    the global `scan_state` dictionary in real-time.
    """
    global scan_state
    start_time = time.time()

    def check_cancel() -> bool:
        with state_lock:
            return scan_state["cancel_requested"]

    def progress_callback(filepath: str, result: Dict[str, Any] = None) -> None:
        """
        Progress callback triggered for each discovered file.
        Updates scanning status and appends results to the global state.
        """
        with state_lock:
            scan_state["current_file"] = filepath
            if result:
                scan_state["results"].append(result)
                scan_state["scanned_count"] = len(scan_state["results"])
                if result["status"] == "malicious":
                    scan_state["flagged_count"] += 1

    try:
        # Pre-calculate total files
        total_files = 0
        if os.path.exists(folder_path):
            for root, _, files in os.walk(folder_path):
                total_files += len(files)
        with state_lock:
            scan_state["total_files"] = total_files

        # Invoke folder scan engine with callbacks
        scan_folder(folder_path, check_cancel_func=check_cancel, progress_callback=progress_callback)
        duration = time.time() - start_time

        with state_lock:
            scan_state["duration"] = duration
            if scan_state["cancel_requested"]:
                scan_state["status"] = "stopped"
            else:
                scan_state["status"] = "completed"

            # Execute auto-quarantine if enabled and scan completed successfully
            if auto_quarantine and not scan_state["cancel_requested"]:
                flagged = [r for r in scan_state["results"] if r["status"] == "malicious"]
                quarantined = 0
                for r in flagged:
                    if quarantine_file(r["filepath"], r["label"]):
                        quarantined += 1
                scan_state["quarantined_count"] = quarantined

            # Log scan summary to file via logger.py
            log_scan_summary(scan_state["results"], duration, scan_state["quarantined_count"])

    except Exception as e:
        with state_lock:
            scan_state["status"] = "error"
            scan_state["current_file"] = f"Error occurred: {e}"
        print(f"[ERROR] Exception in background scan thread: {e}", file=sys.stderr)

class AntivirusWebHandler(http.server.BaseHTTPRequestHandler):
    """
    Custom HTTP request handler serving static files and routing REST API endpoints.
    """

    def send_json_response(self, data: Any, status_code: int = 200) -> None:
        """Helper to send JSON response."""
        try:
            content = json.dumps(data, indent=2).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Access-Control-Allow-Origin", "*")  # CORS support
            self.end_headers()
            self.wfile.write(content)
        except Exception as e:
            print(f"[ERROR] Failed to send JSON response: {e}", file=sys.stderr)

    def send_json_error(self, message: str, status_code: int = 400) -> None:
        """Helper to send JSON error format."""
        self.send_json_response({"error": message}, status_code)

    def do_OPTIONS(self) -> None:
        """Handle CORS pre-flight requests."""
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:
        """Handles GET requests (API endpoints and static UI page)."""
        clean_path = self.path.split("?")[0]

        # 1. API Endpoints
        if clean_path == "/api/status":
            with state_lock:
                self.send_json_response(scan_state)
            return

        elif clean_path == "/api/signatures":
            self.send_json_response(load_signatures())
            return

        elif clean_path == "/api/quarantine":
            self.send_json_response(load_manifest())
            return

        elif clean_path == "/api/logs":
            logs = ""
            if os.path.exists(LOG_FILE_PATH):
                try:
                    with open(LOG_FILE_PATH, "r", encoding="utf-8") as f:
                        logs = f.read()
                except IOError as e:
                    logs = f"Error reading log file: {e}"
            else:
                logs = "No log history available yet."
            self.send_json_response({"logs": logs})
            return

        # 2. Serve Static GUI Files
        if clean_path == "/" or clean_path == "":
            clean_path = "/index.html"

        # Resolve asset path inside gui/ folder
        local_path = os.path.abspath(os.path.join(BASE_DIR, "gui", clean_path.lstrip("/")))
        gui_base = os.path.abspath(os.path.join(BASE_DIR, "gui"))

        # Security check: prevent directory traversal outside gui/
        if not local_path.startswith(gui_base):
            self.send_error(403, "Access Denied")
            return

        if not os.path.exists(local_path) or os.path.isdir(local_path):
            self.send_error(404, "File Not Found")
            return

        # Set content-types
        mime = "text/plain"
        if local_path.endswith(".html"):
            mime = "text/html"
        elif local_path.endswith(".css"):
            mime = "text/css"
        elif local_path.endswith(".js"):
            mime = "application/javascript"
        elif local_path.endswith(".json"):
            mime = "application/json"

        try:
            with open(local_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        except Exception as e:
            self.send_error(500, f"Server Error: {e}")

    def do_POST(self) -> None:
        """Handles POST requests (actions and DB updates)."""
        content_length = int(self.headers.get("Content-Length", 0))
        post_data = self.rfile.read(content_length) if content_length > 0 else b""

        try:
            body = json.loads(post_data.decode("utf-8")) if post_data else {}
        except Exception:
            self.send_json_error("Malformed JSON payload", 400)
            return

        # Start scan request
        if self.path == "/api/scan/start":
            with state_lock:
                if scan_state["status"] == "scanning":
                    self.send_json_error("Scan already running", 400)
                    return

                # Reset status dictionary
                scan_state["status"] = "scanning"
                scan_state["current_file"] = ""
                scan_state["scanned_count"] = 0
                scan_state["flagged_count"] = 0
                scan_state["total_files"] = 0
                scan_state["results"] = []
                scan_state["cancel_requested"] = False
                scan_state["duration"] = 0.0
                scan_state["quarantined_count"] = 0

            folder = body.get("folder", SCAN_FOLDER)
            auto_quarantine = bool(body.get("auto_quarantine", False))

            t = threading.Thread(target=bg_scan_worker, args=(folder, auto_quarantine))
            t.daemon = True
            t.start()

            self.send_json_response({"message": "Scan initiated successfully"})
            return

        # Stop scan request
        elif self.path == "/api/scan/stop":
            with state_lock:
                if scan_state["status"] != "scanning":
                    self.send_json_error("No scan is active to cancel", 400)
                    return
                scan_state["cancel_requested"] = True

            self.send_json_response({"message": "Cancellation request submitted"})
            return

        # Add threat signature manually
        elif self.path == "/api/signatures/add":
            file_hash = body.get("hash", "").strip()
            label = body.get("label", "").strip()

            if not file_hash or not label:
                self.send_json_error("hash and label are required parameters", 400)
                return

            if not validate_sha256(file_hash):
                self.send_json_error("Invalid SHA-256 fingerprint format", 400)
                return

            success = add_signature(file_hash, label)
            if success:
                self.send_json_response({"message": "Signature registered successfully"})
            else:
                self.send_json_error("Failed to register. Double-check duplicates.", 400)
            return

        # Isolate currently flagged files on demand
        elif self.path == "/api/quarantine/isolate":
            with state_lock:
                flagged = [r for r in scan_state["results"] if r["status"] == "malicious"]
                
            if not flagged:
                self.send_json_response({"message": "No active threats found to quarantine", "count": 0})
                return

            quarantined = 0
            for r in flagged:
                if quarantine_file(r["filepath"], r["label"]):
                    quarantined += 1

            with state_lock:
                scan_state["quarantined_count"] += quarantined

            self.send_json_response({"message": "Threats quarantined", "count": quarantined})
            return

        # Restore file back to original location
        elif self.path == "/api/quarantine/restore":
            q_name = body.get("quarantined_name", "").strip()

            if not q_name:
                self.send_json_error("quarantined_name parameter is required", 400)
                return

            success = restore_file(q_name)
            if success:
                self.send_json_response({"message": f"File '{q_name}' restored successfully"})
            else:
                self.send_json_error(f"Failed to restore file '{q_name}'", 400)
            return

        # Delete threat signature manually
        elif self.path == "/api/signatures/delete":
            file_hash = body.get("hash", "").strip().lower()

            if not file_hash:
                self.send_json_error("hash parameter is required", 400)
                return

            if not validate_sha256(file_hash):
                self.send_json_error("Invalid SHA-256 fingerprint format", 400)
                return

            success = delete_signature(file_hash)
            if success:
                self.send_json_response({"message": "Signature deleted successfully"})
            else:
                self.send_json_error("Failed to delete signature. Verify it exists.", 400)
            return

        # Delete file permanently from quarantine
        elif self.path == "/api/quarantine/delete":
            q_name = body.get("quarantined_name", "").strip()

            if not q_name:
                self.send_json_error("quarantined_name parameter is required", 400)
                return

            success = delete_quarantined_file(q_name)
            if success:
                # Update our memory scan state
                with state_lock:
                    if scan_state["quarantined_count"] > 0:
                        scan_state["quarantined_count"] -= 1
                self.send_json_response({"message": f"File '{q_name}' permanently deleted"})
            else:
                self.send_json_error(f"Failed to permanently delete file '{q_name}'", 400)
            return

        self.send_error(404, "Action Not Supported")

def run_server(port: int = 8080) -> None:
    """
    Binds and launches the HTTP listener on the specified port.
    """
    server_address = ("", port)
    
    # Ensure static files folders exist
    os.makedirs(os.path.join(BASE_DIR, "gui"), exist_ok=True)
    
    try:
        httpd = http.server.HTTPServer(server_address, AntivirusWebHandler)
        print(f"\n==================================================")
        print(f"  Basic Antivirus Scanner Web GUI Running")
        print(f"  URL: http://localhost:{port}")
        print(f"==================================================")
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[INFO] Shutting down Web Server.")
    except Exception as e:
        print(f"[ERROR] Failed to start server: {e}", file=sys.stderr)

if __name__ == "__main__":
    run_server(8080)
