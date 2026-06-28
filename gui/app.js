// ==========================================================================
// Javascript Controller - Basic Antivirus Scanner Dashboard
// ==========================================================================

const API_BASE = ""; // Relative paths since served from the same origin
let pollInterval = null;
let currentTab = "dashboard";

// 1. DOM Elements caching
const el = {
    // Stats counters
    scannedFiles: document.getElementById("stat-scanned-files"),
    cleanFiles: document.getElementById("stat-clean-files"),
    flaggedThreats: document.getElementById("stat-flagged-threats"),
    quarantinedFiles: document.getElementById("stat-quarantined-files"),
    signaturesCount: document.getElementById("stat-signatures-count"),
    
    // Shield indicator
    statusShield: document.getElementById("status-shield"),
    statusHeadline: document.getElementById("status-headline"),
    statusSubheadline: document.getElementById("status-subheadline"),
    
    // Scanner
    scanFolderInput: document.getElementById("scan-folder-input"),
    autoQuarantineCheckbox: document.getElementById("auto-quarantine-checkbox"),
    btnStartScan: document.getElementById("btn-start-scan"),
    btnStopScan: document.getElementById("btn-stop-scan"),
    
    // Scan Progress
    scanProgressContainer: document.getElementById("scan-progress-container"),
    scanStatusText: document.getElementById("scan-status-text"),
    scanCurrentFileText: document.getElementById("scan-current-file-text"),
    scanProgressBar: document.getElementById("scan-progress-bar"),
    progressScannedCount: document.getElementById("progress-scanned-count"),
    progressFlaggedCount: document.getElementById("progress-flagged-count"),
    
    // Threat Alert
    threatAlertBanner: document.getElementById("threat-alert-banner"),
    threatAlertCount: document.getElementById("threat-alert-count"),
    
    // Tables
    scanResultsBody: document.getElementById("scan-results-body"),
    signaturesBody: document.getElementById("signatures-list-body"),
    quarantineBody: document.getElementById("quarantine-list-body"),
    
    // Logs
    terminalOutput: document.getElementById("terminal-output")
};

// 2. Tab switcher navigation
function switchTab(tabId) {
    currentTab = tabId;
    
    // Update active nav items classes
    document.querySelectorAll(".nav-item").forEach(item => {
        item.classList.remove("active");
    });
    const activeNav = document.getElementById(`nav-${tabId}`);
    if (activeNav) activeNav.classList.add("active");
    
    // Toggle tab visibility classes
    document.querySelectorAll(".tab-content").forEach(content => {
        content.classList.remove("active");
    });
    const activeTab = document.getElementById(`tab-${tabId}`);
    if (activeTab) activeTab.classList.add("active");

    // Load tab specific contents
    if (tabId === "signatures") {
        fetchSignatures();
    } else if (tabId === "quarantine") {
        fetchQuarantine();
    } else if (tabId === "logs") {
        fetchLogs();
    } else if (tabId === "dashboard") {
        fetchStatus();
        fetchSignatures();
        fetchQuarantine();
    }
}

// 3. API Requests Helpers
async function apiCall(endpoint, method = "GET", data = null) {
    const config = {
        method: method,
        headers: {
            "Content-Type": "application/json"
        }
    };
    if (data) {
        config.body = JSON.stringify(data);
    }
    
    try {
        const response = await fetch(`${API_BASE}${endpoint}`, config);
        const result = await response.json();
        if (!response.ok) {
            throw new Error(result.error || `HTTP error! status: ${response.status}`);
        }
        return result;
    } catch (e) {
        console.error(`API Error on ${endpoint}:`, e);
        return { error: e.message };
    }
}

// 4. Load Current Scanner Status
async function fetchStatus() {
    const state = await apiCall("/api/status");
    if (state.error) return;

    // Update Overview Stats Counts
    if (el.scannedFiles) el.scannedFiles.textContent = state.scanned_count;
    if (el.cleanFiles) el.cleanFiles.textContent = state.scanned_count - state.flagged_count;
    if (el.flaggedThreats) el.flaggedThreats.textContent = state.flagged_count;
    if (el.quarantinedFiles) el.quarantinedFiles.textContent = state.quarantined_count;

    // Update Shield visual indicator based on status/threats
    if (state.flagged_count > 0 && state.quarantined_count < state.flagged_count) {
        el.statusShield.className = "shield-glowing warning";
        el.statusShield.textContent = "⚠️";
        el.statusHeadline.textContent = "Threats Detected";
        el.statusSubheadline.textContent = `${state.flagged_count} malicious sample(s) discovered! Isolate them.`;
    } else {
        el.statusShield.className = "shield-glowing safe";
        el.statusShield.textContent = "🛡️";
        el.statusHeadline.textContent = "System Secured";
        el.statusSubheadline.textContent = "All scanned directories are verified safe.";
    }

    // Handle Active Scanning state vs Idle
    if (state.status === "scanning") {
        el.btnStartScan.disabled = true;
        el.btnStopScan.disabled = false;
        el.scanProgressContainer.classList.remove("hidden");
        
        // Calculate progress percentage based on total files
        let percent = state.total_files > 0 ? Math.round((state.scanned_count / state.total_files) * 100) : 0;
        
        el.scanStatusText.textContent = `Scan In Progress... (${percent}%)`;
        el.scanCurrentFileText.textContent = `Processing: ${state.current_file}`;
        el.progressScannedCount.textContent = `${state.scanned_count} / ${state.total_files || 0}`;
        el.progressFlaggedCount.textContent = state.flagged_count;
        
        el.scanProgressBar.style.width = `${percent}%`;
        
        // Render current scanned files in table
        renderScanResults(state.results);
        el.threatAlertBanner.classList.add("hidden");
    } else {
        // Stopped, completed, or idle
        el.btnStartScan.disabled = false;
        el.btnStopScan.disabled = true;
        
        if (state.status === "completed" || state.status === "stopped") {
            el.scanProgressContainer.classList.remove("hidden");
            el.scanStatusText.textContent = state.status === "completed" ? "Scan Completed Successfully!" : "Scan Cancelled by User.";
            el.scanCurrentFileText.textContent = `Completed processing. Duration: ${state.duration.toFixed(2)}s`;
            el.scanProgressBar.style.width = "100%";
            el.progressScannedCount.textContent = `${state.scanned_count} / ${state.total_files || state.scanned_count}`;
            el.progressFlaggedCount.textContent = state.flagged_count;
            
            renderScanResults(state.results);
            
            // If threats found and not yet quarantined, show alert banner
            if (state.flagged_count > 0 && state.quarantined_count === 0) {
                el.threatAlertBanner.classList.remove("hidden");
                el.threatAlertCount.textContent = state.flagged_count;
            } else {
                el.threatAlertBanner.classList.add("hidden");
            }
        } else {
            // Idle
            el.scanProgressContainer.classList.add("hidden");
            el.threatAlertBanner.classList.add("hidden");
        }
    }
}

// 5. Render Scan Results Table Rows
function renderScanResults(results) {
    if (!results || results.length === 0) {
        el.scanResultsBody.innerHTML = `
            <tr>
                <td colspan="5" class="table-empty">No scan results. Configure directory and start scan.</td>
            </tr>`;
        return;
    }

    el.scanResultsBody.innerHTML = results.map(r => {
        const isMalicious = r.status === "malicious";
        const statusBadge = isMalicious 
            ? `<span class="status-pill malicious">☣️ Flagged</span>` 
            : `<span class="status-pill clean">✅ Clean</span>`;
            
        const sizeStr = formatBytes(r.size);
        const croppedHash = `${r.hash.substring(0, 16)}...${r.hash.substring(48)}`;

        return `
            <tr class="${isMalicious ? 'row-threat' : ''}">
                <td>${r.filepath}</td>
                <td>${sizeStr}</td>
                <td class="code-mono" title="${r.hash}">${croppedHash}</td>
                <td>${statusBadge}</td>
                <td>${r.label || '<span class="text-secondary">—</span>'}</td>
            </tr>`;
    }).join("");
}

// 6. Trigger Scan
async function startScan() {
    const folder = el.scanFolderInput.value.trim();
    const autoQuarantine = el.autoQuarantineCheckbox.checked;

    const res = await apiCall("/api/scan/start", "POST", {
        folder: folder,
        auto_quarantine: autoQuarantine
    });

    if (res.error) {
        alert(`Failed to start scan: ${res.error}`);
        return;
    }
    
    // Instantly refresh UI state and enter rapid status polling
    fetchStatus();
    startPolling();
}

// 7. Stop Scan
async function stopScan() {
    const res = await apiCall("/api/scan/stop", "POST");
    if (res.error) {
        alert(`Failed to stop scan: ${res.error}`);
    }
    fetchStatus();
}

// 8. Isolate threat files on command
async function quarantineThreats() {
    el.threatAlertBanner.classList.add("hidden");
    const res = await apiCall("/api/quarantine/isolate", "POST");
    if (res.error) {
        alert(`Isolation failed: ${res.error}`);
    } else {
        alert(`Successfully isolated ${res.count} malicious file(s) to quarantine.`);
    }
    fetchStatus();
    fetchQuarantine();
}

// 9. Load & Display threat signatures database
async function fetchSignatures() {
    const sigs = await apiCall("/api/signatures");
    if (sigs.error) return;
    
    const hashes = Object.keys(sigs);
    
    // Update DB counts
    if (el.signaturesCount) el.signaturesCount.textContent = hashes.length;

    if (hashes.length === 0) {
        el.signaturesBody.innerHTML = `
            <tr>
                <td colspan="4" class="table-empty">Database contains no signatures. Add one to start.</td>
            </tr>`;
        return;
    }

    el.signaturesBody.innerHTML = hashes.map(hash => {
        const metadata = sigs[hash];
        return `
            <tr>
                <td class="code-mono" title="${hash}">${hash}</td>
                <td><strong>${metadata.label}</strong></td>
                <td>${metadata.added_on}</td>
                <td>
                    <button class="btn btn-danger btn-small" onclick="deleteSignature('${hash}')">
                        Delete
                    </button>
                </td>
            </tr>`;
    }).join("");
}

// 10. Register new threat signature
async function submitSignature(event) {
    event.preventDefault();
    const hashEl = document.getElementById("sig-hash-input");
    const labelEl = document.getElementById("sig-label-input");

    const hash = hashEl.value.trim();
    const label = labelEl.value.trim();

    const res = await apiCall("/api/signatures/add", "POST", { hash, label });
    
    if (res.error) {
        alert(`Error registering signature: ${res.error}`);
    } else {
        hashEl.value = "";
        labelEl.value = "";
        fetchSignatures();
        alert("Signature saved successfully to database!");
    }
}

// 11. Load & Display quarantined items
async function fetchQuarantine() {
    const vault = await apiCall("/api/quarantine");
    if (vault.error) return;

    const files = Object.keys(vault);
    if (files.length === 0) {
        el.quarantineBody.innerHTML = `
            <tr>
                <td colspan="5" class="table-empty">Quarantine Vault is empty. No files isolated.</td>
            </tr>`;
        return;
    }

    el.quarantineBody.innerHTML = files.map(qname => {
        const meta = vault[qname];
        return `
            <tr>
                <td class="code-mono" title="${qname}">${qname}</td>
                <td class="code-mono" title="${meta.original_path}">${meta.original_path}</td>
                <td><strong class="text-danger">${meta.signature_label}</strong></td>
                <td>${meta.quarantined_at}</td>
                <td>
                    <button class="btn btn-secondary btn-small" onclick="restoreQuarantinedFile('${qname}')">
                        Restore File
                    </button>
                    <button class="btn btn-danger btn-small" style="margin-left: 8px;" onclick="deleteQuarantinedFile('${qname}')">
                        Delete Permanently
                    </button>
                </td>
            </tr>`;
    }).join("");
}

// 12. Restore quarantined file
async function restoreQuarantinedFile(quarantinedName) {
    if (!confirm(`Are you sure you want to restore '${quarantinedName}' to its original path?`)) {
        return;
    }
    
    const res = await apiCall("/api/quarantine/restore", "POST", {
        quarantined_name: quarantinedName
    });

    if (res.error) {
        alert(`Restore failed: ${res.error}`);
    } else {
        alert("File restored successfully.");
        fetchQuarantine();
        fetchStatus();
    }
}

// 12b. Delete signature
async function deleteSignature(hash) {
    if (!confirm(`Are you sure you want to permanently delete the threat signature ${hash.substring(0, 8)}...?`)) {
        return;
    }
    
    const res = await apiCall("/api/signatures/delete", "POST", { hash });

    if (res.error) {
        alert(`Delete failed: ${res.error}`);
    } else {
        alert("Signature deleted successfully.");
        fetchSignatures();
        fetchStatus();
    }
}

// 12c. Delete quarantined file permanently
async function deleteQuarantinedFile(quarantinedName) {
    if (!confirm(`Are you sure you want to PERMANENTLY delete '${quarantinedName}' from disk? This cannot be undone.`)) {
        return;
    }
    
    const res = await apiCall("/api/quarantine/delete", "POST", {
        quarantined_name: quarantinedName
    });

    if (res.error) {
        alert(`Permanent delete failed: ${res.error}`);
    } else {
        alert("File deleted permanently from quarantine.");
        fetchQuarantine();
        fetchStatus();
    }
}

// 13. Fetch scan_log.txt details
function escapeHTML(str) {
    return str.replace(/[&<>'"]/g, 
        tag => ({
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            "'": '&#39;',
            '"': '&quot;'
        }[tag] || tag)
    );
}

function formatLogs(rawLogs) {
    return rawLogs.split('\n').map(line => {
        if (!line.trim()) return '';
        let escapedLine = escapeHTML(line);
        
        if (line.includes('[FLAGGED]') || line.includes('[QUARANTINE]') || line.includes('[ERROR]')) {
            return `<span class="log-error">${escapedLine}</span>`;
        } else if (line.includes('[SUCCESS]') || line.includes('[RESTORE]') || line.includes('[DELETE]')) {
            return `<span class="log-success">${escapedLine}</span>`;
        } else if (line.includes('[WARNING]')) {
            return `<span class="log-warning">${escapedLine}</span>`;
        } else if (line.includes('[INFO]')) {
            return `<span class="log-info">${escapedLine}</span>`;
        }
        return escapedLine;
    }).join('\n');
}

async function fetchLogs() {
    const res = await apiCall("/api/logs");
    if (res.error) {
        el.terminalOutput.textContent = `Error loading logs: ${res.error}`;
        return;
    }
    el.terminalOutput.innerHTML = formatLogs(res.logs);
    
    // Auto Scroll to bottom of logs display
    const terminalBody = el.terminalOutput.parentElement;
    if (terminalBody) {
        terminalBody.scrollTop = terminalBody.scrollHeight;
    }
}

// 14. Polling state coordinator
function startPolling() {
    if (pollInterval) clearInterval(pollInterval);
    
    // Poll state status check
    pollInterval = setInterval(async () => {
        const state = await apiCall("/api/status");
        
        // If no scan running, slow down polling frequency
        if (state.status !== "scanning") {
            clearInterval(pollInterval);
            // Default check interval
            pollInterval = setInterval(fetchStatus, 3000);
        }
        
        fetchStatus();
    }, 500); // Fast interval checks (500ms) while scanning
}

// 15. Helper byte layout formatter
function formatBytes(bytes, decimals = 2) {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const dm = decimals < 0 ? 0 : decimals;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + ' ' + sizes[i];
}

// 16. Load Initial State
function init() {
    fetchStatus();
    fetchSignatures();
    fetchQuarantine();
    
    // Set default polling
    pollInterval = setInterval(fetchStatus, 3000);
}

window.onload = init;
