#!/usr/bin/env python3
import os
import sys
import re
import time
import json
import socket
import smtplib
import hashlib
import argparse
import threading
import urllib.parse
import requests
from bs4 import BeautifulSoup
import dns.resolver
from flask import Flask, render_template, jsonify, request, Response

# Flask Setup
script_dir = os.path.dirname(os.path.abspath(__file__))
template_dir = os.path.join(script_dir, 'templates')
app = Flask(__name__, template_folder=template_dir)

# Global Scan Job Reference
active_job = None
job_lock = threading.Lock()

# OSINT Wordlists & Rules
EXCLUDED_WORDS = {
    'jobs', 'careers', 'linkedin', 'hiring', 'recruitment', 'recruiting', 'support', 'office', 'help',
    'contact', 'press', 'media', 'team', 'company', 'corporation', 'ltd', 'inc', 'india', 'manager',
    'head', 'lead', 'recruiter', 'hr', 'human', 'resources', 'people', 'talent', 'acquisition',
    'job', 'search', 'apply', 'now', 'opportunity', 'opportunities', 'vacancy', 'vacancies',
    'work', 'employment', 'career', 'group', 'services'
}

# ----------------- OSINT Helper Functions -----------------

def get_mx_records(domain):
    """Retrieve and sort MX records for the given domain."""
    try:
        answers = dns.resolver.resolve(domain, 'MX')
        records = sorted(answers, key=lambda r: r.preference)
        return [str(r.exchange).rstrip('.') for r in records]
    except Exception:
        return []

def verify_email_smtp(email, mx_records):
    """Perform SMTP handshake validation for the given email against MX records."""
    if not mx_records:
        return "Unknown (No MX)", "Could not verify without MX records"
    
    sender_email = "verify@osint-mail-finder.local"
    for mx in mx_records:
        try:
            # Connect to port 25
            server = smtplib.SMTP(timeout=5)
            server.connect(mx, 25)
            server.helo(socket.gethostname())
            server.mail(sender_email)
            code, message = server.rcpt(str(email))
            server.quit()
            
            # SMTP Codes:
            # 250: Requested mail action okay, completed (Recipient exists)
            # 550: Requested action not taken: mailbox unavailable (Recipient doesn't exist)
            if code == 250:
                return "Valid", f"Accepted (Code 250): {message.decode('utf-8', errors='ignore')}"
            elif code == 550:
                return "Invalid", f"Rejected (Code 550): {message.decode('utf-8', errors='ignore')}"
            else:
                return "Unknown", f"Code {code}: {message.decode('utf-8', errors='ignore')}"
        except (smtplib.SMTPConnectError, socket.timeout, socket.error) as e:
            # Fallback to next MX if connection issues
            continue
        except Exception as e:
            return "Unknown (Blocked)", str(e)
            
    return "Unknown (Timeout)", "Failed to connect to any MX server over port 25"

def check_catch_all(domain, mx_records):
    """Check if the MX server accepts all mail addresses (catch-all behavior)."""
    # Test with a randomized email address
    random_email = f"catchall_test_abc123xyz_{int(time.time())}@{domain}"
    status, _ = verify_email_smtp(random_email, mx_records)
    return status == "Valid"

def check_gravatar(email):
    """Check if the email has a profile registered on Gravatar."""
    email_hash = hashlib.md5(email.strip().lower().encode('utf-8')).hexdigest()
    url = f"https://en.gravatar.com/{email_hash}.json"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    }
    try:
        r = requests.get(url, headers=headers, timeout=5)
        if r.status_code == 200:
            return True, r.json()
        return False, None
    except Exception:
        return False, None

def search_duckduckgo(query):
    """Scrape DuckDuckGo Lite search results for the given query."""
    url = "https://html.duckduckgo.com/html/"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    }
    params = {"q": query}
    try:
        r = requests.get(url, params=params, headers=headers, timeout=10)
        if r.status_code != 200:
            return []
        soup = BeautifulSoup(r.text, 'html.parser')
        results = []
        for result in soup.find_all('div', class_='result'):
            a_tag = result.find('a', class_='result__a')
            snippet_tag = result.find('a', class_='result__snippet')
            if a_tag:
                title = a_tag.text.strip()
                link = a_tag['href']
                snippet = snippet_tag.text.strip() if snippet_tag else ""
                
                # Decode DuckDuckGo redirect link if present
                if link.startswith("//duckduckgo.com/l/?uddg="):
                    parsed = urllib.parse.urlparse(link)
                    queries = urllib.parse.parse_qs(parsed.query)
                    if "uddg" in queries:
                        link = queries["uddg"][0]
                elif link.startswith("//"):
                    link = "https:" + link
                    
                results.append({
                    "title": title,
                    "link": link,
                    "snippet": snippet
                })
        return results
    except Exception:
        return []

def extract_names_from_title(title):
    """Extract First and Last Names from LinkedIn profile search result titles."""
    # Split by typical title separators
    parts = re.split(r'[-|@,:\(\)]', title)
    if not parts:
        return None
    
    candidate = parts[0].strip()
    candidate = re.sub(r'\s+', ' ', candidate)
    words = [w.strip() for w in candidate.split(' ') if w.strip()]
    
    # We look for exactly 2 or 3 words (First Name, Middle, Last)
    if len(words) not in [2, 3]:
        return None
        
    # All words must be alphabetic
    if not all(w.isalpha() for w in words):
        return None
        
    # Check for excluded corporate words
    for w in words:
        if w.lower() in EXCLUDED_WORDS:
            return None
            
    # Success
    if len(words) == 2:
        return words[0], words[1]
    else:
        return words[0], words[2] # skip middle name

def extract_emails_from_text(text, domain):
    """Extract raw emails ending in the target domain from search snippets/titles."""
    pattern = r'[a-zA-Z0-9._%+-]+@' + re.escape(domain)
    emails = re.findall(pattern, text, re.IGNORECASE)
    return [e.lower() for e in emails]

def generate_permutations(first, last, domain):
    """Generate common naming convention email permutations."""
    first = first.lower().strip()
    last = last.lower().strip()
    if not first or not last:
        return []
        
    patterns = [
        f"{first}.{last}@{domain}",        # jane.doe@domain.com
        f"{first}{last}@{domain}",          # janedoe@domain.com
        f"{first[0]}{last}@{domain}",        # jdoe@domain.com
        f"{first}{last[0]}@{domain}",        # janed@domain.com
        f"{first}_{last}@{domain}",        # jane_doe@domain.com
        f"{last}.{first}@{domain}",        # doe.jane@domain.com
        f"{first[0]}.{last}@{domain}",      # j.doe@domain.com
        f"{first}@{domain}"                 # jane@domain.com
    ]
    return list(dict.fromkeys(patterns))

# ----------------- Core Scan Worker Class -----------------

class ScanJob:
    def __init__(self, domain, org_name, config):
        self.domain = domain.lower().strip()
        self.org_name = org_name.strip() if org_name else domain.split('.')[0].capitalize()
        self.config = config
        self.is_running = True
        self.progress = 0
        self.logs = []
        self.results = []
        self.stats = {
            "total_checked": 0,
            "valid": 0,
            "catch_all": 0,
            "invalid": 0,
            "unknown": 0,
            "gravatar": 0
        }
        self.lock = threading.Lock()
        self.thread = None

    def add_log(self, message):
        timestamp = time.strftime("%H:%M:%S")
        with self.lock:
            log_line = f"[{timestamp}] {message}"
            self.logs.append(log_line)
            # Print to stdout in server mode
            print(log_line)

    def add_result(self, email, email_type, source, dns_status, smtp_status, gravatar_status, confidence):
        with self.lock:
            # Prevent duplicates
            if any(r['email'] == email for r in self.results):
                return
            
            result_item = {
                "email": email,
                "type": email_type,
                "source": source,
                "dns": dns_status,
                "smtp": smtp_status,
                "gravatar": "Found" if gravatar_status else "Not Found",
                "confidence": confidence
            }
            self.results.append(result_item)
            
            # Update stats counters
            self.stats["total_checked"] += 1
            if smtp_status == "Valid" or gravatar_status:
                self.stats["valid"] += 1
            elif smtp_status == "Catch-all Detected":
                self.stats["catch_all"] += 1
            elif smtp_status == "Invalid":
                self.stats["invalid"] += 1
            else:
                self.stats["unknown"] += 1
                
            if gravatar_status:
                self.stats["gravatar"] += 1

    def verify_single_email(self, email, mx_records, is_catch_all):
        """Verifies a single email and returns (smtp_status, gravatar_status, confidence)."""
        # 1. Gravatar Footprint Check
        gravatar_status = False
        if self.config.get("verify_gravatar", True):
            gravatar_status, _ = check_gravatar(email)
            
        # 2. SMTP Verification
        smtp_status = "Unknown"
        if mx_records and self.config.get("verify_smtp", True):
            if is_catch_all:
                smtp_status = "Catch-all Detected"
            else:
                smtp_status, _ = verify_email_smtp(email, mx_records)
        else:
            smtp_status = "Skipped"
            
        # 3. Calculate Confidence Score
        confidence = 10
        if gravatar_status and smtp_status == "Valid":
            confidence = 100
        elif gravatar_status:
            confidence = 98
        elif smtp_status == "Valid":
            confidence = 95
        elif smtp_status == "Catch-all Detected":
            confidence = 50
        elif smtp_status == "Skipped":
            confidence = 30
        elif smtp_status == "Invalid":
            confidence = 5
        else:
            confidence = 20
            
        return smtp_status, gravatar_status, confidence

    def run(self):
        try:
            self.add_log(f"🕵️‍♂️ Starting HR OSINT Finder for {self.domain} ({self.org_name})")
            
            # Step 1: Resolve DNS MX Records
            self.progress = 10
            self.add_log("Step 1/5: Resolving DNS MX records...")
            mx_records = get_mx_records(self.domain)
            if not mx_records:
                self.add_log("⚠️ No MX records found. SMTP verification will be skipped.")
                dns_status = "No MX"
            else:
                self.add_log(f"Found {len(mx_records)} MX records: {', '.join(mx_records)}")
                dns_status = "Active"
                
            if not self.is_running: return
            
            # Step 2: Catch-all Check
            self.progress = 20
            self.add_log("Step 2/5: Probing MX servers for Catch-all behavior...")
            is_catch_all = False
            if mx_records and self.config.get("verify_smtp", True):
                is_catch_all = check_catch_all(self.domain, mx_records)
                if is_catch_all:
                    self.add_log("⚠️ Catch-all behavior DETECTED. Server accepts all recipient addresses.")
                else:
                    self.add_log("✅ No Catch-all detected. Precise verification enabled.")
            else:
                self.add_log("Skipping SMTP catch-all check (SMTP verification disabled or no MX).")
                
            if not self.is_running: return
            
            # Step 3: Check common role accounts
            self.progress = 40
            self.add_log("Step 3/5: Probing standard corporate HR/recruiting roles...")
            role_prefixes = [
                "hr", "careers", "jobs", "recruiting", "recruitment", "hiring", 
                "talent", "people", "work", "employment", "career", "joinus"
            ]
            
            for prefix in role_prefixes:
                if not self.is_running: return
                email = f"{prefix}@{self.domain}"
                self.add_log(f"Probing role account: {email}")
                smtp_status, gravatar_status, confidence = self.verify_single_email(email, mx_records, is_catch_all)
                
                # Add all guessed roles to show user
                self.add_result(email, "Role Mail", "Role Dictionary Guessing", dns_status, smtp_status, gravatar_status, confidence)
                time.sleep(0.3)
                
            if not self.is_running: return
            
            # Step 4: Scraping search engines
            self.progress = 60
            self.add_log("Step 4/5: Scraping search engine for HR profiles & emails...")
            extracted_names = []
            raw_scraped_emails = []
            
            if self.config.get("scrape", True):
                queries = [
                    f'site:linkedin.com/in "{self.org_name}" "HR"',
                    f'site:linkedin.com/in "{self.org_name}" "recruiter"',
                    f'site:linkedin.com/in "{self.org_name}" "talent acquisition"',
                    f'site:linkedin.com/in "{self.org_name}" "human resources"',
                    f'"{self.domain}" "careers" email',
                    f'"{self.domain}" "HR" email'
                ]
                
                for q in queries:
                    if not self.is_running: return
                    self.add_log(f"Searching DuckDuckGo for: {q}")
                    search_results = search_duckduckgo(q)
                    self.add_log(f"Returned {len(search_results)} search index entries.")
                    
                    for res in search_results:
                        # Extract any raw emails matching the domain from text snippet
                        emails = extract_emails_from_text(res['title'] + " " + res['snippet'], self.domain)
                        for e in emails:
                            if e not in raw_scraped_emails:
                                raw_scraped_emails.append(e)
                                self.add_log(f"Direct scraped email found: {e}")
                                
                        # Extract names from LinkedIn result titles
                        if "linkedin.com/in" in q or "linkedin.com/in" in res['link']:
                            name_pair = extract_names_from_title(res['title'])
                            if name_pair:
                                first, last = name_pair
                                if (first, last) not in extracted_names:
                                    extracted_names.append((first, last))
                                    self.add_log(f"Discovered HR staff profile: {first} {last}")
                                    
                    time.sleep(1.0) # Rate limit gap
            else:
                self.add_log("Skipping search engine scraping.")
                
            # Verify and add raw scraped emails
            for e in raw_scraped_emails:
                if not self.is_running: return
                smtp_status, gravatar_status, confidence = self.verify_single_email(e, mx_records, is_catch_all)
                self.add_result(e, "Role/General", "Direct Scraped Search Snippet", dns_status, smtp_status, gravatar_status, confidence)
                
            if not self.is_running: return
            
            # Step 5: Test Name Permutations
            self.progress = 80
            self.add_log(f"Step 5/5: Checking email permutations for {len(extracted_names)} staff profiles...")
            
            if self.config.get("permutations", True) and extracted_names:
                tested_permutations = 0
                max_permutations = self.config.get("max_permutations", 50)
                
                for first, last in extracted_names:
                    if tested_permutations >= max_permutations:
                        self.add_log(f"Reached cap of {max_permutations} permutations. Stopping to avoid MX block.")
                        break
                        
                    perms = generate_permutations(first, last, self.domain)
                    self.add_log(f"Permuting: {first} {last} ({len(perms)} permutations)")
                    
                    for email in perms:
                        if not self.is_running: return
                        
                        smtp_status, gravatar_status, confidence = self.verify_single_email(email, mx_records, is_catch_all)
                        
                        # Only report results that are Valid, Catch-all, or Gravatar Found.
                        # Do not report 550 Invalid permutations as it pollutes the output.
                        if smtp_status in ["Valid", "Catch-all Detected"] or gravatar_status:
                            self.add_result(email, f"Employee ({first} {last})", "LinkedIn Permutation", dns_status, smtp_status, gravatar_status, confidence)
                            self.add_log(f"✨ Found valid staff email: {email} (SMTP: {smtp_status}, Gravatar: {'Found' if gravatar_status else 'Not Found'})")
                            
                        tested_permutations += 1
                        time.sleep(0.3)
            else:
                if not extracted_names:
                    self.add_log("No employee profiles found to run permutations.")
                else:
                    self.add_log("Skipping employee name permutations.")
                    
            self.progress = 100
            self.add_log("🎉 OSINT scan finished successfully!")
            self.is_running = False
            
        except Exception as e:
            self.add_log(f"❌ Scan execution failed: {str(e)}")
            self.is_running = False

# ----------------- Flask Web API Routes -----------------

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/start', methods=['POST'])
def api_start():
    global active_job
    data = request.json or {}
    domain = data.get("domain")
    org_name = data.get("org_name", "")
    
    if not domain:
        return jsonify({"error": "Target domain is required"}), 400
        
    config = {
        "scrape": data.get("scrape", True),
        "permutations": data.get("permutations", True),
        "verify_smtp": data.get("verify_smtp", True),
        "verify_gravatar": data.get("verify_gravatar", True),
        "max_permutations": int(data.get("max_permutations", 50))
    }
    
    with job_lock:
        if active_job and active_job.is_running:
            return jsonify({"error": "A scan job is already running"}), 400
            
        active_job = ScanJob(domain, org_name, config)
        active_job.thread = threading.Thread(target=active_job.run)
        active_job.thread.daemon = True
        active_job.thread.start()
        
    return jsonify({"status": "Scan started", "domain": domain})

@app.route('/api/status', methods=['GET'])
def api_status():
    global active_job
    with job_lock:
        if not active_job:
            return jsonify({"status": "Idle"})
            
        with active_job.lock:
            return jsonify({
                "status": "Running" if active_job.is_running else "Finished",
                "progress": active_job.progress,
                "domain": active_job.domain,
                "org_name": active_job.org_name,
                "logs": active_job.logs,
                "results": active_job.results,
                "stats": active_job.stats
            })

@app.route('/api/stop', methods=['POST'])
def api_stop():
    global active_job
    with job_lock:
        if active_job and active_job.is_running:
            active_job.is_running = False
            active_job.add_log("🛑 Scan stop signal received. Stopping thread gracefully...")
            return jsonify({"status": "Scan stopping"})
        return jsonify({"status": "No active scan job running"})

@app.route('/api/permute', methods=['POST'])
def api_permute():
    data = request.json or {}
    first = data.get("first_name", "").strip()
    last = data.get("last_name", "").strip()
    domain = data.get("domain", "").strip().lower()
    
    if not first or not last or not domain:
        return jsonify({"error": "First Name, Last Name, and Domain are all required"}), 400
        
    mx_records = get_mx_records(domain)
    is_catch_all = False
    if mx_records:
        is_catch_all = check_catch_all(domain, mx_records)
        
    perms = generate_permutations(first, last, domain)
    results = []
    
    for email in perms:
        gravatar_status, _ = check_gravatar(email)
        smtp_status = "Unknown"
        if mx_records:
            if is_catch_all:
                smtp_status = "Catch-all Detected"
            else:
                smtp_status, _ = verify_email_smtp(email, mx_records)
        else:
            smtp_status = "Skipped (No MX)"
            
        confidence = 10
        if gravatar_status and smtp_status == "Valid":
            confidence = 100
        elif gravatar_status:
            confidence = 98
        elif smtp_status == "Valid":
            confidence = 95
        elif smtp_status == "Catch-all Detected":
            confidence = 50
        elif smtp_status == "Invalid":
            confidence = 5
        else:
            confidence = 20
            
        results.append({
            "email": email,
            "smtp": smtp_status,
            "gravatar": "Found" if gravatar_status else "Not Found",
            "confidence": confidence
        })
        time.sleep(0.1)
        
    return jsonify({
        "domain": domain,
        "mx_found": len(mx_records) > 0,
        "catch_all": is_catch_all,
        "results": results
    })

# ----------------- CLI Mode Logic -----------------

def run_cli(domain, org_name, output_file, max_perms):
    config = {
        "scrape": True,
        "permutations": True,
        "verify_smtp": True,
        "verify_gravatar": True,
        "max_permutations": max_perms
    }
    
    job = ScanJob(domain, org_name, config)
    # Run synchronously in the main thread for CLI
    job.run()
    
    print("\n" + "="*50)
    print(f"OSINT SCAN RESULTS FOR {domain.upper()}")
    print("="*50)
    print(f"Total Emails Probed: {job.stats['total_checked']}")
    print(f"Valid/Verified:      {job.stats['valid']}")
    print(f"Catch-all:           {job.stats['catch_all']}")
    print(f"Invalid:             {job.stats['invalid']}")
    print(f"Unknown/Blocked:     {job.stats['unknown']}")
    print("-"*50)
    
    # Sort results by confidence score descending
    sorted_results = sorted(job.results, key=lambda x: x['confidence'], reverse=True)
    
    for r in sorted_results:
        status_color = "\033[92m[VALID]" if r['confidence'] >= 90 else "\033[93m[MAYBE]" if r['confidence'] >= 50 else "\033[90m[UNVERIFIED]"
        reset = "\033[0m"
        print(f"{status_color} {r['email']}{reset} ({r['type']})")
        print(f"  └─ Source: {r['source']} | SMTP: {r['smtp']} | Gravatar: {r['gravatar']} | Conf: {r['confidence']}%")
        
    if output_file:
        try:
            with open(output_file, 'w') as f:
                if output_file.endswith('.json'):
                    json.dump(job.results, f, indent=4)
                else:
                    # CSV output
                    import csv
                    writer = csv.DictWriter(f, fieldnames=["email", "type", "source", "dns", "smtp", "gravatar", "confidence"])
                    writer.writeheader()
                    writer.writerows(job.results)
            print(f"\n[+] Results saved to {output_file}")
        except Exception as e:
            print(f"\n[-] Error writing output file: {e}")

# ----------------- Main Entrypoint -----------------

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="HR Mail OSINT Finder Tool")
    parser.add_argument("--domain", type=str, help="Target company domain name (e.g., google.com)")
    parser.add_argument("--org", type=str, help="Target company name (e.g., Google)")
    parser.add_argument("--cli", action="store_true", help="Run in CLI mode directly instead of starting local server")
    parser.add_argument("--output", type=str, help="Output file path (CSV or JSON) for CLI mode")
    parser.add_argument("--max-perms", type=int, default=50, help="Maximum employee email permutations to check")
    parser.add_argument("--port", type=int, default=8080, help="Web server port (default: 8080)")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Web server host (default: 127.0.0.1)")
    
    args = parser.parse_args()
    
    if args.cli:
        if not args.domain:
            print("[-] Error: Domain is required for CLI mode. Use --domain <domain.com>")
            sys.exit(1)
        run_cli(args.domain, args.org, args.output, args.max_perms)
    else:
        # Start Web Server
        print("*"*60)
        print("   🔍 STARTING HR MAIL OSINT FINDER WEB DASHBOARD   ")
        print(f"   Dashboard URL: http://{args.host}:{args.port}")
        print("*"*60)
        
        # Ensure templates folder exists
        if not os.path.exists(template_dir):
            os.makedirs(template_dir)
            
        app.run(host=args.host, port=args.port, debug=False)
