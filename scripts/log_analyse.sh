# Write the Bash script to disk so we can chmod & run it.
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

# Build an ISO8601 cutoff. GNU date and BSD date have different syntax.
CUTOFF="$(date -u -d "-${WINDOW} seconds" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null \
        || date -u -v-"${WINDOW}"S '+%Y-%m-%dT%H:%M:%SZ')"

# Convenience: filter the log to the time window once.
# Portable awk: timestamp is always the first field, "ts=2026-...Z".
WIN_FILE="${OUT_DIR}/window.log"
awk -v cutoff="$CUTOFF" '
  $1 ~ /^ts=/ {
    ts = substr($1, 4)              # strip leading "ts="
    if (ts >= cutoff) print
  }
' "$LOG_FILE" > "$WIN_FILE"

# 1. SQLi-suspected logins (the auth-bypass signature)
grep 'event=login_success' "$WIN_FILE" | grep 'sqli_suspected=true' \
  | awk '{
      ip=user=att="";
      for (i=1;i<=NF;i++) {
        if      ($i ~ /^ip=/)                  ip=$i;
        else if ($i ~ /^user=/)                user=$i;
        else if ($i ~ /^attempted_user=/)      att=$i;
      }
      print "SQLI_LOGIN_BYPASS " ip " " user " " att
    }' | tee -a "$ALERTS" || true

# 2. SQLi-suspected comment searches (the UNION-extraction signature)
grep 'event=comment_search' "$WIN_FILE" | grep 'sqli_suspected=true' \
  | awk '{
      ip=q="";
      for (i=1;i<=NF;i++) {
        if      ($i ~ /^ip=/) ip=$i;
        else if ($i ~ /^q=/)  q=$i;
      }
      print "SQLI_SEARCH " ip " " q
    }' | tee -a "$ALERTS" || true

# 3. XSS-suspected comments
grep 'event=comment_posted' "$WIN_FILE" | grep 'xss_suspected=true' \
  | awk '{
      ip=user=bp="";
      for (i=1;i<=NF;i++) {
        if      ($i ~ /^ip=/)            ip=$i;
        else if ($i ~ /^user=/)          user=$i;
        else if ($i ~ /^body_preview=/)  bp=$i;
      }
      print "STORED_XSS " ip " " user " " bp
    }' | tee -a "$ALERTS" || true

# 4. Login-failure brute force: > 10 failures from one IP in window
grep 'event=login_failure' "$WIN_FILE" \
  | grep -oE 'ip=[^ ]+' | sort | uniq -c | sort -rn \
  | awk '$1 > 10 {print "BRUTE_FORCE_LOGIN " $2 " failures=" $1}' \
  | tee -a "$ALERTS"

# 5. Register-failure spike (account-spray indicator)
reg_fail=$(grep -c 'event=register_failure' "$WIN_FILE" || true)
[[ "$reg_fail" -gt 20 ]] \
  && echo "REGISTER_SPRAY count=${reg_fail}" | tee -a "$ALERTS"

# 6. Top 10 IPs and event mix (informational)
{
  echo "=== TOP 10 IPs (last ${WINDOW}s) ==="
  grep -oE 'ip=[^ ]+' "$WIN_FILE" | sort | uniq -c | sort -rn | head -10
  echo
  echo "=== EVENT MIX ==="
  grep -oE 'event=[a-z_]+' "$WIN_FILE" | sort | uniq -c | sort -rn
} > "$SUMMARY"

alerts=$(wc -l < "$ALERTS")
echo
echo "[+] $alerts alerts written to $ALERTS"
echo "[+] Summary in $SUMMARY"
exit $([[ "$alerts" -gt 0 ]] && echo 1 || echo 0)
"""