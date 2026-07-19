# Phishing Triage and Threat Analysis

This project is a semi-automated system designed to analyze suspicious emails made for my dad because he is scared to open random emails. It is hosted on my own private homelab. It extracts artifacts such as headers, URLs, and attachments, and evaluates them using the VirusTotal API and Proxmox VE for secure sandboxing. The system is designed to be accessed securely via Twingate Zero-Trust Network Access (ZTNA).

## Key Features

* Email Header Inspection: Parses headers to verify authentication protocols (SPF, DKIM, DMARC) and detect spoofing.
* Artifact Extraction: Automatically extracts attachments and embedded URLs from .eml files.
* Threat Intelligence: Forwards extracted payloads and URLs to VirusTotal for signature and behavioral analysis.
* Isolated Sandboxing: Utilizes Proxmox VE to provision isolated virtual environments for safe artifact detonation.
* Zero-Trust Architecture: Secured via Twingate, eliminating the need for public IP exposure or open inbound firewall ports.

## Project Structure

* main.py: The primary script to execute the analysis pipeline.
* email_parser.py: Handles the parsing of .eml files, extracting headers, body content, and attachments.
* vt_client.py: Manages communication with the VirusTotal API for scanning and retrieving reports.
* config.py: Loads and manages environment variables and system configurations.
* requirements.txt: Lists the Python dependencies required to run the project.
* .env: (User created) Stores sensitive credentials.

## Prerequisites

* Python 3.8 or higher
* VirusTotal API Key
* Proxmox VE server configured with API access
* Twingate Client (for secure remote access to the internal network)

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/username/phishing-triage-analysis.git
   cd phishing-triage-analysis
   ```

2. Set up a virtual env:
   ```bash
   python3 -m venv phishing_api_env
   source phishing_api_env/bin/activate
   ```

3. Configure environment variables:
   Create a `.env` file in the root directory of the project and add your credentials:
   ```env
   VT_API_KEY=your_virustotal_api_key
   ```
## Usage

To run the analysis on a sample email, execute the main script and provide the target file path:

```bash
python main.py --file path/to/suspicious_email.eml
```

## Example Output
The script will output a JSON response containing the analysis results:

```json
{
  "status": "success",
  "data": {
    "metadata": {
      "From": "Security Team <security@paypal-update-urgent.com>",
      "Return-Path": "bounce@spammer.net"
    },
    "authentication_results": {
      "SPF": "Fail",
      "DKIM": "Fail/None",
      "DMARC": "Fail/None"
    },
    "vt_results": {
      "status": "malicious",
      "positives": 15,
      "total": 92
    },
    "attachments": [
      {
        "filename": "Invoice_Overdue.exe",
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "vt_score": "55/70 (MALWARE)"
      }
    ]
  }
}
```

