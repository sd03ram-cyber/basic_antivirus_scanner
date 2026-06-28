# Basic Antivirus Scanner

Welcome! This is an educational, fully functional command-line Python tool designed as a **signature-based antivirus scanner**.

This project contains **no real malware** and uses **no real malware signatures**. It is intended strictly for learning cybersecurity concepts, demonstrating how file hashing, database lookups, logging, and quarantine isolation interact.

---

## How It Works (For Beginners)

1. **Every file has a unique fingerprint:** When you hash a file using a cryptographic algorithm (like SHA-256), it reads the file's binary contents and produces a unique 64-character string of numbers and letters. If you change even a single character or punctuation mark inside the file, the hash value changes completely (known as the *avalanche effect*).
2. **We maintain a "wanted list" of bad fingerprints:** This database (`data/signatures.json`) records the hashes of files we have designated as malicious.
3. **The scanner inspects directories:** The engine walks through a folder, computes the hash of every file it discovers, and compares that hash against our database.
4. **Action is taken on matches:** If a file's fingerprint matches an entry in the database, the engine flags it as "malicious." The user is prompted to move it to a safe `quarantine/` folder, which renames the file with a timestamp so it cannot accidentally be executed, leaving a trace manifest in case the user wants to restore it.

---

## Folder Structure

```text
basic_antivirus_scanner/
│
├── main.py                  -> Entry point. Runs the CLI menu or parses arguments.
├── scanner.py                -> Core scanning engine (hashing + folder walking).
├── signature_db.py           -> Signature database operations (loads, validates, saves).
├── quarantine.py              -> Handles isolating threats & restoring quarantined files.
├── logger.py                  -> Records scan history and outputs terminal boxes.
├── config.py                  -> Stores path constants and config values (SHA-256).
├── utils.py                   -> Small helpers for formatting byte size and timestamps.
│
├── data/
│   └── signatures.json        -> Database storing known "threat" signatures.
│
├── test_files/
│   ├── safe_file_1.txt        -> Benign file sample.
│   ├── safe_file_2.txt        -> Benign file sample.
│   └── fake_malware_sample.txt-> Harmless file used as a test threat.
│
├── quarantine/                -> Folder where isolated threat files are moved.
│   └── manifest.json          -> Metadata about quarantined files for restoration.
│
├── logs/
│   └── scan_log.txt           -> Log history of scans, flags, and quarantines.
│
├── tests/
│   └── test_scanner.py        -> Automated unit tests.
│
└── requirements.txt           -> States reliance on Python standard libraries.
```

---

## Setup Instructions

### Prerequisites
- **Python**: Version 3.6 or higher.
- **Dependencies**: None! This project runs entirely on Python's built-in libraries (`hashlib`, `os`, `shutil`, `json`, `datetime`, `argparse`, `unittest`).

### Running the Application

To start the interactive command-line interface:
```bash
python main.py
```

To run a scan automatically from the command line:
```bash
python main.py --scan
```

To calculate and register the hash of a file as a threat directly:
```bash
python main.py --add-signature test_files/fake_malware_sample.txt --label "Simulated-Threat-A"
```

To automatically quarantine threats when running a CLI scan:
```bash
python main.py --scan --quarantine
```

---

## Step-by-Step Usage Walkthrough

### 1. Register a Threat
1. Run the script: `python main.py`.
2. Choose option `4` ("Add the CURRENT hash of a specific file").
3. Input the path to our test threat: `test_files/fake_malware_sample.txt`.
4. Give it a threat name label, e.g., `Test-Trojan-Demo`.
5. The hash is calculated and written to `data/signatures.json`.

### 2. Run a Full Scan
1. Select option `1` ("Run a full scan").
2. Press Enter to scan the default `test_files/` folder.
3. Watch the scanner list files. When it reaches `fake_malware_sample.txt`, it will print `[FLAGGED] ... MALICIOUS (Matched: Test-Trojan-Demo)`.
4. It will ask: `Move these 1 file(s) to quarantine? (y/n):`. Type `y` and press Enter.

### 3. Verify Isolation
1. Check the `test_files/` directory. You will see that `fake_malware_sample.txt` has disappeared!
2. Open the `quarantine/` folder. You will find the file renamed, e.g., `fake_malware_sample.txt.20260620_143000.quarantined`.
3. Open `quarantine/manifest.json` to inspect the restoration record.

### 4. Restore the File (Optional)
1. Choose option `5` ("View quarantine folder contents").
2. The quarantined file will be listed with its original details.
3. Answer `y` to the restore prompt, copy the quarantined filename (e.g. `fake_malware_sample.txt.20260620_143000.quarantined`), and press Enter.
4. Verify the file has returned to `test_files/` with its original name.

---

## How Real Antivirus Software Differs

While signature scanning is an essential layer of security, modern antivirus programs go far beyond simple hash matching:
- **Heuristic Analysis:** Real AVs scan files for suspicious patterns of instructions (e.g., trying to modify system files) even if the file's exact hash has never been seen before.
- **Behavioral Monitoring:** Employs real-time surveillance to block programs that act maliciously in memory (e.g., trying to encrypt user documents, modifying system registry entries, or injecting code into other processes).
- **Sandboxing:** Suspicious files are executed inside an isolated virtual environment (sandbox) to monitor their behavior before allowing them to run on the main operating system.
- **Cloud Lookups:** AV software queries cloud threat intelligence servers in real time to leverage instant global telemetry.

---

## Ethical Use Disclaimer

This tool is created for **strictly educational purposes** to teach basic computer security concepts.
- It does **not** protect your system against actual computer viruses or malware.
- It does **not** contain or utilize any real malicious code or databases of real malware hashes.
- Do not use this tool to compile, store, or manage actual malicious hashes or files.
