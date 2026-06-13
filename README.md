# HR Mail OSINT Finder

HR Mail OSINT Finder is a powerful Open Source Intelligence (OSINT) tool designed for security researchers, penetration testers, and security audits to find and verify email addresses of HR, recruiting, and talent acquisition personnel of target companies.

It includes both a command-line interface and a premium, responsive, dark-mode web dashboard.

## Features

- **Recon Crawler**: Scrapes public indexes (via DuckDuckGo Lite) to harvest company email lists and staff LinkedIn profiles.
- **Role Dictionary Probing**: Guesses common HR roles (e.g. `hr@`, `careers@`, `recruitment@`, `talent@`).
- **Convention Generator**: Creates 8 different naming permutations for discovered HR employees.
- **Multi-Level Verification**:
  - **DNS MX Resolvers**: Resolves active mail exchange records.
  - **SMTP Handshake (Port 25)**: Validates mailbox delivery without sending emails.
  - **Catch-All Protection**: Detects wildcard mail servers.
  - **Gravatar Profiles (HTTPS)**: Hashes and matches digital footprints (bypasses Port 25 firewall blocks).
- **Web Dashboard**: Modern, glassmorphic analytics panel with live log streaming, statistics counters, results filtering, exporting (CSV/JSON), and name permutation sandbox testing.

## Getting Started

### Prerequisites

Ensure you have Python 3 and the following dependencies installed:

```bash
pip install requests beautifulsoup4 dnspython flask
```

### Installation

Clone the repository and enter the directory:

```bash
git clone <your-repository-url>
cd hr-osint-finder
```

### Run Web Dashboard

Launch the local web dashboard:

```bash
python3 hr_osint_finder.py
```
Open your browser and navigate to `http://127.0.0.1:8080`.

### Run CLI Scan

To perform a direct command line scan:

```bash
python3 hr_osint_finder.py --domain example.com --org "Example Corp" --cli --output results.csv
```

## Disclaimer

This tool is designed for authorized penetration testing, security audits, and educational/research purposes only. The authors assume no liability for misuse or damage caused by this utility.
