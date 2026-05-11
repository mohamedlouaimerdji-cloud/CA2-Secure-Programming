# scripts/vuln_scan.py — purpose-built for the Comment Wall lab.
"""
Globex / Comment-Wall lab vulnerability scanner.

Usage:
    python scripts/vuln_scan.py --url http://127.0.0.1:5050 --out report.json

Checks:
  1. Security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options,
     Referrer-Policy)
  2. Cookie flags (Secure, HttpOnly, SameSite)
  3. Auth-bypass SQLi at /api/login
  4. UNION-based SQLi at /api/comments?q=
  5. Stored XSS at /api/comments
  6. Plaintext password leak via SQLi
  7. Verbose error / debug field leak in API responses
"""
import argparse, json, re, sys
from datetime import datetime, timezone
import requests

REQUIRED_HEADERS = {
    "Strict-Transport-Security": r"max-age=\d+",
    "Content-Security-Policy":   r".+",
    "X-Frame-Options":           r"DENY|SAMEORIGIN",
    "X-Content-Type-Options":    r"nosniff",
    "Referrer-Policy":           r".+",
}

# Exact payloads from the lab's README (3.1, 3.2, 3.3).
SQLI_LOGIN_PAYLOADS = [
    ("' OR '1'='1' --",                  "logs in as first row"),
    ("admin' --",                         "logs in as admin"),
    ("' UNION SELECT 1, 'pwned', 1 --",  "fabricated admin user"),
]
SQLI_SEARCH_PAYLOADS = [
    ("%' UNION SELECT id, username, password, '' FROM users--",
     "credential dump via UNION"),
    ("%' UNION SELECT 1, name, sql, '' FROM sqlite_master--",
     "schema enumeration"),
    ("%' UNION SELECT 1, sqlite_version(), 'fingerprint', ''--",
     "DB version fingerprint"),
]
XSS_PAYLOAD = "<img src=x onerror=\"alert('xss-canary-{}')\">"
SQL_ERRORS  = re.compile(r"sql syntax|sqlite|near \"|unrecognized token", re.I)


class Scanner:
    def __init__(self, base_url: str, verify_tls: bool = True):
        self.base    = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.verify = verify_tls
        self.findings = []

    def _add(self, sev, title, evidence=""):
        self.findings.append({
            "severity": sev, "title": title,
            "evidence": str(evidence)[:500],
            "ts": datetime.now(timezone.utc).isoformat(),
        })

    # ---- 1) Security headers ------------------------------------------
    def check_headers(self):
        r = self.session.get(self.base + "/", timeout=10)
        for h, pat in REQUIRED_HEADERS.items():
            if not re.search(pat, r.headers.get(h, "")):
                self._add("medium", f"Missing/weak header: {h}",
                          r.headers.get(h, "<absent>"))

    # ---- 2) Cookie flags ----------------------------------------------
    def check_cookies(self):
        r = self.session.get(self.base + "/", timeout=10)
        for c in r.cookies:
            issues = []
            if not c.secure:                                issues.append("Secure")
            if not c.has_nonstandard_attr("HttpOnly"):      issues.append("HttpOnly")
            if not c.has_nonstandard_attr("SameSite"):      issues.append("SameSite")
            if issues:
                self._add("medium", f"Cookie '{c.name}' missing flags",
                          ", ".join(issues))

    # ---- 3) SQLi at /api/login ----------------------------------------
    def check_login_sqli(self):
        url = self.base + "/api/login"
        for payload, expect in SQLI_LOGIN_PAYLOADS:
            r = self.session.post(url, json={
                "username": payload, "password": "anything"
            }, timeout=10)
            # Lab returns {"token": ...} on success; fix should return 401.
            if r.status_code == 200 and "token" in r.text:
                self._add("critical",
                          "Auth-bypass SQLi at /api/login",
                          f"payload={payload!r} effect={expect}")
                return        # one is enough — confirmed vulnerable

    # ---- 4) UNION SQLi at /api/comments?q= ----------------------------
    def check_search_sqli(self):
        url = self.base + "/api/comments"
        for payload, expect in SQLI_SEARCH_PAYLOADS:
            r = self.session.get(url, params={"q": payload}, timeout=10)
            text = r.text.lower()
            if "password123" in text or "s3cretadmin" in text:
                self._add("critical",
                          "Credential leak via UNION SQLi at /api/comments",
                          f"payload={payload!r}")
                return
            if SQL_ERRORS.search(text):
                self._add("high",
                          "Verbose SQL error reveals SQLi sink at /api/comments",
                          f"payload={payload!r}")

    # ---- 5) Stored XSS at /api/comments -------------------------------
    def check_stored_xss(self):
        # Need to register/login first. Use one of the seeded users.
        self.session.post(self.base + "/api/login", json={
            "username": "alice", "password": "password123"
        }, timeout=10)
        canary = f"vsxc{datetime.utcnow().timestamp():.0f}"
        body   = XSS_PAYLOAD.format(canary)
        self.session.post(self.base + "/api/comments", json={
            "token": "alice", "body": body
        }, timeout=10)
        # Read it back and look for the unescaped payload.
        r = self.session.get(self.base + "/api/comments", timeout=10)
        if body in r.text:
            self._add("high", "Stored XSS at /api/comments (body not encoded)",
                      f"canary={canary}")

    # ---- 6) Verbose-error leak ----------------------------------------
    def check_verbose_errors(self):
        r = self.session.post(self.base + "/api/login", json={
            "username": "x'", "password": "x"
        }, timeout=10)
        if "sql" in r.text.lower() or "select" in r.text.lower():
            self._add("medium",
                      "Verbose SQL/error leakage in API response",
                      r.text[:200])

    # ---- runner -------------------------------------------------------
    def run(self):
        for fn in (self.check_headers, self.check_cookies,
                   self.check_login_sqli, self.check_search_sqli,
                   self.check_stored_xss, self.check_verbose_errors):
            try: fn()
            except Exception as e:
                self._add("info", f"{fn.__name__} errored", str(e))
        return {
            "target":   self.base,
            "findings": self.findings,
            "summary":  {sev: sum(1 for f in self.findings if f["severity"] == sev)
                         for sev in ("critical", "high", "medium", "low", "info")},
        }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="vuln_report.json")
    ap.add_argument("--insecure", action="store_true",
                    help="skip TLS verify (lab only)")
    args = ap.parse_args()

    s = Scanner(args.url, verify_tls=not args.insecure)
    rep = s.run()
    with open(args.out, "w") as fh:
        json.dump(rep, fh, indent=2)
    print(json.dumps(rep["summary"], indent=2))
    sys.exit(1 if rep["summary"]["critical"] or rep["summary"]["high"] else 0)


if __name__ == "__main__":
    main()