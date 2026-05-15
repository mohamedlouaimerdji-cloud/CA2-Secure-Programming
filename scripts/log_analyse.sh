#!/usr/bin/env bash
# log_analyse.sh  -- Comment Wall audit-log analyser
# Usage: ./log_analyse.sh [/path/to/access.log] [WINDOW_SECONDS]
set -euo pipefail

LOG_FILE="${1:-./access.log}"
WINDOW="${2:-3600}"
OUT_DIR="$(mktemp -d -t cw-logs-XXXX)"
ALERTS="${OUT_DIR}/alerts.log"
SUMMARY="${OUT_DIR}/summary.txt"

[[ -r "$LOG_FILE" ]] || { echo "Cannot read $LOG_FILE"; exit 2; }
echo "[*] Analysing ${LOG_FILE} (last ${WINDOW}s)"
echo "[*] Output dir: ${OUT_DIR}"
: > "$ALERTS"

# Build ISO8601 cutoff
CUTOFF="$(date -u -d "-${WINDOW} seconds" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null \
        || date -u -v-"${WINDOW}"S '+%Y-%m-%dT%H:%M:%SZ')"

# Filter to time window
WIN_FILE="${OUT_DIR}/window.log"
awk -v cutoff="$CUTOFF" '
{
  for (i=1; i<=NF; i++) {
    if ($i ~ /^ts=/) {
      ts = substr($i, 4)
      if (ts >= cutoff) { print; break }
    }
  }
}' "$LOG_FILE" > "$WIN_FILE"

# Proper logfmt parser using Python — handles quoted values with spaces
PARSED="${OUT_DIR}/parsed.txt"
python3 - "$WIN_FILE" > "$PARSED" <<'PYEOF'
import sys, re

def parse_line(line):
    fields = {}
    pattern = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|[^\s]+)')
    for m in pattern.finditer(line):
        key = m.group(1)
        val = m.group(2)
        if val.startswith('"') and val.endswith('"'):
            val = val[1:-1].replace('\\"', '"')
        fields[key] = val
    return fields

with open(sys.argv[1]) as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        fields = parse_line(line)
        for k, v in fields.items():
            print(f"{k}={v}")
        print("LINE_END")
PYEOF

# Process parsed blocks with awk
awk '
function reset() {
    ts=""; event=""; ip=""; user=""; attempted=""; q=""; preview=""
    sqli_login="false"; sqli_search="false"; xss="false"
}
BEGIN { reset() }
/^LINE_END$/ {
    if (event=="login_success" && sqli_login=="true")
        print "SQLI_LOGIN_BYPASS ts="ts" ip="ip" user="user" attempted_user="attempted
    if (event=="comment_search" && sqli_search=="true")
        print "SQLI_SEARCH ts="ts" ip="ip" q="q
    if (event=="comment_posted" && xss=="true")
        print "STORED_XSS ts="ts" ip="ip" user="user" body_preview="preview
    if (event=="login_failure")
        fail_ips[ip]++
    reset(); next
}
{
    n = index($0, "=")
    key = substr($0, 1, n-1)
    val = substr($0, n+1)
    if (key=="ts")             ts=val
    if (key=="event")          event=val
    if (key=="ip")             ip=val
    if (key=="user")           user=val
    if (key=="attempted_user") attempted=val
    if (key=="q")              q=val
    if (key=="body_preview")   preview=val
    if (key=="sqli_suspected" && (event=="login_success" || event=="")) sqli_login=val
    if (key=="sqli_suspected" && event=="comment_search") sqli_search=val
    if (key=="xss_suspected")  xss=val
}
END {
    for (ip in fail_ips)
        if (fail_ips[ip] > 10)
            print "BRUTE_FORCE_LOGIN ip="ip" failures="fail_ips[ip]
}
' "$PARSED" | tee -a "$ALERTS"

# Summary
{
    echo "=== TOP 10 IPs (last ${WINDOW}s) ==="
    grep -oE 'ip=[^ ]+' "$WIN_FILE" | sort | uniq -c | sort -rn | head -10
    echo
    echo "=== EVENT MIX ==="
    grep -oE 'event=[a-z_]+' "$WIN_FILE" | sort | uniq -c | sort -rn
    echo
    echo "=== ALERT COUNTS ==="
    awk '{print $1}' "$ALERTS" | sort | uniq -c | sort -rn
} > "$SUMMARY"

alerts=$(wc -l < "$ALERTS")
echo
echo "[+] ${alerts} alerts written to ${ALERTS}"
echo "[+] Summary -> ${SUMMARY}"
echo
cat "$SUMMARY"
echo
if [[ "$alerts" -gt 0 ]]; then
    echo "=== ALERTS ==="
    cat "$ALERTS"
fi

exit $([[ "$alerts" -gt 0 ]] && echo 1 || echo 0)