

## Overview

This repository contains the security assessment and automation scripts for the Comment Wall application — a deliberately vulnerable Flask web application used as the basis for CA2. The assessment documents four headline vulnerabilities, proposes fixes, and delivers three automation scripts for vulnerability scanning, log analysis, and containerised deployment.

---

## Repository Structure

```
.
├── .github/
│   └── workflows/
│       └── ci.yml              # 5-stage CI/CD security pipeline
├── scripts/
│   ├── vuln_scan.py            # Python vulnerability scanner
│   ├── log_analyse.sh          # Bash log analyser
│   └── deploy.sh               # Docker deployment with rollback
├── vuln-demo/
│   └── vuln-demo/
│       ├── app.py              # Vulnerable Flask application
│       ├── requirements.txt    # App dependencies
│       └── static/             # Frontend JS, CSS
├── screenshots/                # Evidence screenshots
├── Dockerfile                  # Docker container recipe
├── report.json                 # Vulnerability scanner output
├── deploy_output.txt           # Successful deployment evidence
└── deploy_rollback.txt         # Rollback demonstration evidence
```

---

## 1. Running the Vulnerable Application

### Prerequisites
- Python 3.12+
- pip

### Steps

```bash
# Navigate to the app folder
cd vuln-demo/vuln-demo

# Create virtual environment
python -m venv .venv

# Activate (Windows)
.venv\Scripts\activate

# Activate (Mac/Linux)
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run the app
python app.py
```

The app starts at **http://127.0.0.1:5050**

> ⚠️ This app is intentionally vulnerable. Run on localhost only. Never expose to a network.

### Pre-seeded users
| Username | Password | Role |
|----------|----------|------|
| alice | password123 | user |
| bob | hunter2 | user |
| admin | S3cretAdmin! | admin |

### Reset the database and logs
```bash
rm vuln.db access.log
python app.py  # recreates on next start
```

---

## 2. Running the Vulnerability Scanner

### Prerequisites
```bash
pip install requests beautifulsoup4
```

### Usage
```bash
# Make sure the app is running first, then:
python scripts/vuln_scan.py --url http://127.0.0.1:5050 --out report.json
```

### What it checks
- Missing security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy)
- SQL injection auth bypass at `/api/login`
- UNION-based credential extraction at `/api/comments?q=`
- Stored XSS via comment injection
- Verbose SQL error leakage

### Expected output against the vulnerable app
```json
{
  "critical": 2,
  "high": 0,
  "medium": 6,
  "low": 0,
  "info": 0
}
```

The full findings are written to `report.json`. The scanner exits with code 1 when critical or high findings are present.

---

## 3. Running the Log Analyser

### Prerequisites
- Git Bash (Windows) or any Bash shell (Mac/Linux)
- Python 3 (used internally by the script for logfmt parsing)

### Usage
```bash
# Analyse last hour of logs (default)
bash scripts/log_analyse.sh vuln-demo/vuln-demo/access.log

# Analyse all logs (no time limit)
bash scripts/log_analyse.sh vuln-demo/vuln-demo/access.log 999999999
```

### What it detects
| Alert | Trigger |
|-------|---------|
| SQLI_LOGIN_BYPASS | login_success with sqli_suspected=true |
| SQLI_SEARCH | comment_search with sqli_suspected=true |
| STORED_XSS | comment_posted with xss_suspected=true |
| BRUTE_FORCE_LOGIN | More than 10 login failures from one IP |

### Output
The script writes two files to a temp directory:
- `alerts.log` — machine-readable alerts, one per line
- `summary.txt` — human-readable top IPs, event mix, alert counts

The script exits with code 1 when alerts are raised (CI-friendly).

---

## 4. Running the Docker Deployment

### Prerequisites
- Docker Desktop installed and running

### Successful deployment
```bash
bash scripts/deploy.sh latest
```

Expected output:
```
[*] Pre-flight checks
[*] Building Docker image comment-wall:latest...
[*] Starting container...
[*] Health-checking http://127.0.0.1:5050/ (timeout 20s)
[+] HEALTHY after 1s — deployment SUCCESS tag=latest
```

The app runs inside a Docker container at **http://127.0.0.1:5050**

### Rollback demonstration
To demonstrate the rollback mechanism, point the health check at an unused port — the script will automatically restore the previous image:
```bash
# Edit deploy.sh: change HEALTH_URL to http://127.0.0.1:9999/
bash scripts/deploy.sh latest
# Output: ROLLBACK complete — previous version is back up
```

### Docker commands
```bash
# Check running containers
docker ps

# Stop the container
docker stop comment-wall-app

# View container logs
docker logs comment-wall-app
```

---

## 5. CI/CD Pipeline

The pipeline runs automatically on every push to `main` or `develop`.

View pipeline runs at:  
**https://github.com/mohamedlouaimerdji-cloud/CA2-Secure-Programming/actions**

### Pipeline stages
| Stage | Tool | Purpose |
|-------|------|---------|
| static-checks | Bandit, pip-audit | SAST + dependency audit |
| build-and-scan | Docker, Trivy | Container build + image CVE scan |
| dast | vuln_scan.py | Dynamic scan against live app |
| deploy-staging | deploy.sh | Deploy to staging (develop branch) |
| deploy-prod | deploy.sh | Deploy to production (manual approval) |

The pipeline correctly fails on `static-checks` because Bandit detects the f-string SQL injection vulnerabilities in the vulnerable app — demonstrating the security gate working as intended.

---

## 6. Evidence Files

| File | Description |
|------|-------------|
| `report.json` | Vulnerability scanner output — 2 criticals, 6 mediums |
| `deploy_output.txt` | Successful Docker deployment log |
| `deploy_rollback.txt` | Rollback demonstration log |
| `screenshots/` | All evidence screenshots |

---

## References
- OWASP Top 10: https://owasp.org/www-project-top-ten/
- Flask-Talisman: https://github.com/GoogleCloudPlatform/flask-talisman
- Bandit: https://bandit.readthedocs.io/
- Docker best practices: https://docs.docker.com/develop/develop-images/dockerfile_best-practices/
