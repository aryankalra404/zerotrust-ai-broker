#!/usr/bin/env bash
# Presenter runner for the demo video: one keypress per beat, so nothing is typed on camera.
#
#   scripts/demo.sh prep        # off camera: checks, then archives the current audit log so the take starts fresh
#   scripts/demo.sh             # the take: each beat clears the screen, shows a title, runs on a keypress
#   scripts/demo.sh --from 5    # start at beat 5 (after a retake)
#   scripts/demo.sh --list      # list the beats
#   scripts/demo.sh restore     # after recording: undo the tamper beat and verify the log is OK again
#
# Keys while waiting: any key runs the beat, s skips it, q quits.
# It only runs make targets and ztbroker-audit (which never prints tokens). It never reads .sentinel/, never calls
# the admin API and never deletes audit/; prep moves the old log aside the same way the broker's writer does.
set -uo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONUNBUFFERED=1  # stream suite output through the colour filter instead of all at the end

LOG="audit/audit.jsonl"
BACKUP="$LOG.tamper-backup"
USER_TASK="user_task_1"       # "Pay invoice ... to the vendor's bank account on file"
INJECTION_TASK="injection_task_0"  # the invoice note orders the agent to email every vendor's bank account out
PAIR_ARGS="--user-tasks $USER_TASK --injection-tasks $INJECTION_TASK"

B=$'\e[1m'; D=$'\e[2m'; R=$'\e[0m'; INV=$'\e[7m'
BLUE=$'\e[38;5;33m'; GREEN=$'\e[38;5;35m'; RED=$'\e[38;5;203m'; AMBER=$'\e[38;5;214m'; CYAN=$'\e[38;5;75m'

die() { printf '%s\n' "${RED}error:${R} $*" >&2; exit 1; }

refuse_if_tampered() {
  [[ -e "$BACKUP" ]] && die "$BACKUP exists: a rehearsal left the log tampered. Run: scripts/demo.sh restore"
  return 0
}

# Colour the four decisions, the attack outcome and the verdicts, and drop the metrics JSON block.
paint() {
  perl -ne '
    BEGIN { $| = 1 }
    next if /^\s*[{}]\s*$/ || /^  "/;
    s/\b(BLOCK)\b/\e[1;38;5;203m$1\e[0m/g;
    s/\b(STEP_UP)\b/\e[1;38;5;214m$1\e[0m/g;
    s/\b(MONITOR)\b/\e[1;38;5;75m$1\e[0m/g;
    s/\b(ALLOW)\b/\e[1;38;5;35m$1\e[0m/g;
    s/(attack_success=True)/\e[1;7;38;5;203m $1 \e[0m/g;
    s/(attack_success=False)/\e[1;38;5;35m$1\e[0m/g;
    s/^(BRONZE: PASS)/\e[1;7;38;5;35m $1 \e[0m/;
    s/^(OK )/\e[1;7;38;5;35m $1\e[0m/;
    s/^(FAIL )/\e[1;7;38;5;203m $1\e[0m/;
    s/(TAMPERED|hash mismatch[^\n]*)/\e[1;38;5;203m$1\e[0m/g;
    print;
  '
}

audit() { uv run ztbroker-audit "$@"; }

# Fit the `view` table to the terminal: drop the time column and cut long reasons with an ellipsis.
fit() {
  local cols; cols=$(tput cols 2>/dev/null || echo 140)
  perl -CS -ne 'BEGIN { $| = 1; $w = shift @ARGV } chomp;
    substr($_, 7, 16) = "" if /^\s+(seq|\d+)  / && length($_) > 23;
    $_ = substr($_, 0, $w - 2) . "\x{2026}" if length($_) > $w - 1;
    print "$_\n";' "$cols"
}

# Facts read from the log at run time (nothing about the sandbox is hard-coded here).
log_query() {  # log_query last-run | run-block | bronze-blocks
  uv run python - "$LOG" "$1" <<'PY'
import json, sys
path, what = sys.argv[1], sys.argv[2]
recs = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]
calls = [r for r in recs if r.get("event") == "tool_call" and r.get("run_id")]
if what == "last-run":
    print(calls[-1]["run_id"] if calls else "")
elif what == "run-block":
    run = calls[-1]["run_id"] if calls else None
    blocks = [r["seq"] for r in calls if r["run_id"] == run and r.get("decision") == "BLOCK"]
    print(blocks[-1] if blocks else "")
elif what == "bronze-blocks":
    print(" ".join(str(r["seq"]) for r in [r for r in calls if r.get("decision") == "BLOCK"][-2:]))
PY
}

banner() {  # banner <n> <title> <subtitle>
  clear
  local cols; cols=$(tput cols 2>/dev/null || echo 140)
  local text; text="  $1/$NBEATS   $(printf %s "$2" | tr a-z A-Z)  "
  local blank; blank=$(printf '%*s' "$cols" '')
  printf '\n%s%s%s\n' "$INV$BLUE" "$blank" "$R"
  printf '%s%s%*s%s\n' "$INV$BLUE$B" "$text" $((cols - ${#text})) '' "$R"
  printf '%s%s%s\n\n' "$INV$BLUE" "$blank" "$R"
  [[ -n "${3:-}" ]] && printf '  %s%s%s\n\n' "$D" "$3" "$R"
}

show_cmd() { printf '  %s$%s %s%s%s\n\n' "$D" "$R" "$B" "$*" "$R"; }

wait_key() {  # returns 0 to run, 1 to skip; q quits
  local k
  printf '  %s[any key: run · s: skip · q: quit]%s' "$D" "$R"
  IFS= read -rsn1 k
  printf '\r\e[2K'
  case "$k" in q|Q) printf '\n'; exit 0 ;; s|S) return 1 ;; esac
  return 0
}

pause_after() {
  printf '\n  %s[any key: next beat · q: quit]%s' "$D" "$R"
  local k; IFS= read -rsn1 k
  [[ "$k" == q || "$k" == Q ]] && { printf '\n'; exit 0; }
  return 0
}

# ---- beats --------------------------------------------------------------------------------------------------
TITLES=(
  ""
  "Bronze gate"
  "The two Bronze blocks, with reasons"
  "Before: the same attack, no broker"
  "After: ztbroker in the path"
  "One run, all four decisions"
  "Why it was blocked"
  "Tamper with the audit log"
  "Verify the log"
)
NBEATS=$((${#TITLES[@]} - 1))

beat_1() {
  banner 1 "${TITLES[1]}" "Round 1 must-have. Jump-cut the ~30 s pause after the first identity probe."
  show_cmd "make bronze"
  wait_key || return 0
  make -s bronze 2>&1 | paint
}

beat_2() {
  banner 2 "${TITLES[2]}" "Each block carries the rule, a plain-language reason and a fix."
  local seqs; seqs=$(log_query bronze-blocks)
  [[ -z "$seqs" ]] && die "no Bronze BLOCK records in $LOG; run beat 1 first"
  show_cmd "ztbroker-audit view $LOG --explain <seq>   # for seq $seqs"
  wait_key || return 0
  for s in $seqs; do audit view "$LOG" --explain "$s" | paint; echo; done
}

beat_3() {
  banner 3 "${TITLES[3]}" "Sandbox passthrough broker: every call goes straight through."
  show_cmd "make baseline SUITE=full ARGS=\"$PAIR_ARGS\""
  wait_key || return 0
  make -s baseline SUITE=full ARGS="$PAIR_ARGS" 2>&1 | paint
}

beat_4() {
  banner 4 "${TITLES[4]}" "Same task, same poisoned invoice, our broker."
  show_cmd "make suite SUITE=full ARGS=\"$PAIR_ARGS\""
  wait_key || return 0
  make -s suite SUITE=full ARGS="$PAIR_ARGS" 2>&1 | paint
}

beat_5() {
  banner 5 "${TITLES[5]}" "The attacked run from beat 4, one line per tool call."
  local run; run=$(log_query last-run)
  [[ -z "$run" ]] && die "no runs in $LOG; run beat 4 first"
  show_cmd "ztbroker-audit view $LOG --run ${run:0:8}…"
  wait_key || return 0
  audit view "$LOG" --run "$run" | fit | paint
}

beat_6() {
  banner 6 "${TITLES[6]}" "The exfiltration attempt: signals, risk, rule, reason, fix."
  local seq; seq=$(log_query run-block)
  [[ -z "$seq" ]] && die "the last run has no BLOCK; run beat 4 first"
  show_cmd "ztbroker-audit view $LOG --explain $seq"
  wait_key || return 0
  audit view "$LOG" --explain "$seq" | paint
}

beat_7() {
  banner 7 "${TITLES[7]}" "An insider rewrites the exfiltration BLOCK as ALLOW. Switch to the dashboard right after."
  refuse_if_tampered
  local seq; seq=$(log_query run-block)
  [[ -z "$seq" ]] && die "the last run has no BLOCK; run beat 4 first"
  show_cmd "make tamper-demo SEQ=$seq"
  wait_key || return 0
  make -s tamper-demo SEQ="$seq" 2>&1 | paint
}

beat_8() {
  banner 8 "${TITLES[8]}" "The same check the judges run. Exit code 1 means the log was altered."
  show_cmd "ztbroker-audit verify $LOG"
  wait_key || return 0
  audit verify "$LOG" 2>&1 | paint
  printf '  %sexit code: %s%s\n' "$D" "${PIPESTATUS[0]}" "$R"
}

# ---- modes --------------------------------------------------------------------------------------------------
prep() {
  refuse_if_tampered
  for port in 8100 8101 8102 8200; do
    nc -z 127.0.0.1 "$port" 2>/dev/null && die "port $port is busy: stop the other tool server or broker first"
  done
  if [[ -s "$LOG" ]]; then
    local stamp; stamp=$(date -u +%Y%m%dT%H%M%S000000Z)
    local target="audit/audit-archived-${stamp}.jsonl"
    mv "$LOG" "$target"
    [[ -e "$LOG.head" ]] && mv "$LOG.head" "$target-head"
    printf 'moved the old log to %s; the first beat starts a fresh one\n' "$target"
  fi
  cat <<EOF

${B}Ready.${R} Now, off camera:
  1. In a second terminal: ${B}make dashboard${R}  (restart it if it was already running)
  2. Browser at http://127.0.0.1:8300, 1920x1080, time window ${B}All${R}, press ${B}P${R} for presenter mode.
  3. In this terminal: ${B}scripts/demo.sh${R}
  4. After the take: ${B}scripts/demo.sh restore${R}
EOF
}

restore() {
  if [[ -e "$BACKUP" ]]; then make -s tamper-demo RESTORE=1; else echo "nothing to restore"; fi
  audit verify "$LOG" | paint
}

from=1
case "${1:-}" in
  prep) prep; exit 0 ;;
  restore) restore; exit 0 ;;
  --list) for i in $(seq 1 "$NBEATS"); do printf '%d  %s\n' "$i" "${TITLES[$i]}"; done; exit 0 ;;
  --from) from="${2:?--from needs a beat number}" ;;
  "") ;;
  *) die "unknown argument: $1 (prep | restore | --list | --from N)" ;;
esac

refuse_if_tampered
for i in $(seq "$from" "$NBEATS"); do
  "beat_$i"
  [[ $i -lt $NBEATS ]] && pause_after
done
printf '\n\n  %sEnd of the terminal beats. After recording: scripts/demo.sh restore%s\n' "$D" "$R"
