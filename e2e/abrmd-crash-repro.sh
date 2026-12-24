#!/usr/bin/env bash
# abrmd-crash-repro.sh: provoke tpm2-abrmd's abort (GLib ghash.c, g_hash_table_remove_node, nnodes > 0) on software TPMs,
# and keep a core and a backtrace of it (regalia-kms-2xa2). A tool to run by hand on a Linux host; no CI job runs it.
#
# IT NEEDS UBUNTU'S BROKER TO MEAN ANYTHING: the abort was seen with ubuntu-26.04's tpm2-abrmd package and the GLib it runs with.
# Another distribution's or a self-built broker is another binary with another GLib: a run without a crash there says nothing
# about the runner's, and a crash there may be another one. The run prints the versions it had (versions.txt). In CI, the
# three-node fixture itself prints the stack of a broker that dies (e2e/lib/threenode.py, _abrmd_stack), with no core kept.
#
# WHAT IT DOES: ${BROKERS} independent sets, each one swtpm, one private dbus-daemon and one tpm2-abrmd in front of the swtpm,
# as the three-node fixture gives each of its nodes (e2e/lib/threenode.py). Each broker is then hammered for DURATION
# seconds with BURSTS of short-lived tpm2_* clients. Each client opens a connection, runs one command and closes it.
# WHY BURSTS, not a steady load: the suspected cause is an insert (a client connecting) racing a remove (a client leaving)
# on an unlocked hash table, which loses an update of its entry count. A count one too low is only noticed when the table
# drains, so every burst ends with no client connected.
#
# IT CHANGES NOTHING OUTSIDE ITS OWN TEMPORARY DIRECTORY: no root needed, no system bus, no /etc, no sysctl. The kernel's
# core pattern is system-wide, so it is read and never written. CATCH says how the crash is caught:
#   native  the broker runs on its own with ulimit -c unlimited, in a directory of its own, where a relative core pattern
#           ("core", "core.%p") puts the core. Used when the host's pattern is relative; a systemd-coredump host works too
#           (the core is fetched with coredumpctl). gdb, if present, reads the backtrace from the core
#   gdb     the broker runs under gdb, which stops at the fatal signal and writes the backtrace and the core itself, whatever
#           the host's pattern. It can shift the timing a little
#   auto    (default) native with a relative pattern, else gdb, else native through coredumpctl, else refused
#
# USAGE: bash e2e/abrmd-crash-repro.sh           (any user; as root the broker is given --allow-root)
#   DURATION=600   seconds of load        BROKERS=3   sets side by side (1-8)
#   CLIENTS=12     largest burst (2-27: 27 is the broker's default connection limit)
#   KILL_PCT=0     percentage of clients killed mid-command (a client that dies instead of closing)
#   CATCH=auto     auto, native or gdb    DEBUGINFOD=0   1 lets gdb fetch symbols from the host's configured debuginfod
#   KEEP=0         1 keeps the directory after a run without a crash too
#   SWTPM_EXTRA=   extra swtpm flags, for a container that refuses its seccomp filter (--seccomp action=none)
# NEEDS swtpm, dbus-daemon, tpm2-abrmd, tpm2-tools, libtss2-tcti-tabrmd0 (the clients' side), procps; gdb for a backtrace. The
# -dbgsym packages of tpm2-abrmd and GLib (or DEBUGINFOD=1) turn the backtrace's addresses into function names and lines.
#
# EXIT: 0 crashed, core and backtrace kept   1 no crash in the time given (that does not show the bug is absent)
#       2 could not run, or the load never worked   3 crashed, but the core or the backtrace is missing
#       4 a broker ended without a crash signal
set -uo pipefail
export LC_ALL=C
unset G_MESSAGES_DEBUG

DURATION="${DURATION:-600}" BROKERS="${BROKERS:-3}" CLIENTS="${CLIENTS:-12}" KILL_PCT="${KILL_PCT:-0}"
CATCH="${CATCH:-auto}" DEBUGINFOD="${DEBUGINFOD:-0}" KEEP="${KEEP:-0}"
CALL_S=10                                             # one client's limit: a call that does not return is a failure, not a hang
read -r -a extra <<< "${SWTPM_EXTRA:-}"

die(){ echo "abrmd-crash-repro: $*" >&2; exit 2; }
number(){ [[ "$2" =~ ^[0-9]{1,6}$ ]] && [ "$((10#$2))" -ge "$3" ] && [ "$((10#$2))" -le "$4" ] || die "$1 must be a number from $3 to $4, not '$2'"; }
number DURATION "$DURATION" 1 86400; number BROKERS "$BROKERS" 1 8; number CLIENTS "$CLIENTS" 2 27; number KILL_PCT "$KILL_PCT" 0 100
DURATION=$((10#$DURATION)) BROKERS=$((10#$BROKERS)) CLIENTS=$((10#$CLIENTS)) KILL_PCT=$((10#$KILL_PCT))
[ "$(uname -s)" = Linux ] || die "Linux only"
for tool in swtpm dbus-daemon tpm2-abrmd tpm2_getcap tpm2_getrandom tpm2_readclock tpm2_pcrread timeout pgrep; do
  command -v "$tool" >/dev/null || die "$tool is required"
done

# ---- how a crash is caught
pattern="$(cat /proc/sys/kernel/core_pattern)" || die "cannot read the kernel's core pattern"
have_gdb=no; command -v gdb >/dev/null && have_gdb=yes
native=no
case "$pattern" in
  '|'*systemd-coredump*) command -v coredumpctl >/dev/null && native=coredumpctl ;;
  ''|'|'*|*/*) ;;                                     # another handler, or a fixed directory that is not ours
  *) native=file ;;
esac
[ "$(ulimit -H -c)" = unlimited ] || native=no        # a lower hard limit would cut the core short
case "$CATCH" in
  auto) if [ "$native" = file ]; then CATCH=native; elif [ "$have_gdb" = yes ]; then CATCH=gdb; elif [ "$native" != no ]; then CATCH=native
        else die "no way to keep a core here: the core pattern is '$pattern', the hard core limit $(ulimit -H -c), and gdb is not installed"; fi ;;
  native) [ "$native" != no ] || die "CATCH=native cannot find a core here (pattern '$pattern', hard limit $(ulimit -H -c)): use CATCH=gdb" ;;
  gdb) [ "$have_gdb" = yes ] || die "CATCH=gdb, and gdb is not installed" ;;
  *) die "CATCH must be auto, native or gdb, not '$CATCH'" ;;
esac
[ "$have_gdb" = yes ] || echo "NOTE gdb is not installed: a core would be kept with NO backtrace (exit 3)"
symbols=off; [ "$DEBUGINFOD" = 1 ] && symbols=on
GDB=(gdb -q -batch -nx -ex "set pagination off" -ex "set confirm off" -ex "set debuginfod enabled $symbols")

# ---- the one directory everything is in
W="$(mktemp -d "${TMPDIR:-/tmp}/abrmd-crash.XXXXXX")" || die "no temporary directory"
[ -d "$W" ] && [[ "$W" == /*/abrmd-crash.?????? ]] || die "unexpected temporary directory '$W'"
[ "${#W}" -le 80 ] || { rmdir "$W"; die "TMPDIR is too long for a unix socket's path: $W"; }
keep=$KEEP
declare -A RUN=() TPM=() BUS=() DRIVER=()             # by set number: this shell's children
inferior(){ if [ "$CATCH" = gdb ]; then pgrep -P "${RUN[$1]}" -x tpm2-abrmd; else echo "${RUN[$1]}"; fi; }
# shellcheck disable=SC2329,SC2317                    # run by the trap
cleanup(){
  local n p
  trap - EXIT INT TERM
  touch "$W/stop"
  for p in "${DRIVER[@]}"; do kill -TERM "$p" 2>/dev/null; done
  for n in "${!RUN[@]}"; do p="$(inferior "$n")"; [ -n "$p" ] && kill -TERM "$p" 2>/dev/null; done
  for _ in $(seq 1 25); do                            # the brokers first: under gdb, gdb ends with its broker
    p=0; for n in "${!RUN[@]}"; do kill -0 "${RUN[$n]}" 2>/dev/null && p=1; done
    [ "$p" = 0 ] && break; sleep 0.2
  done
  for n in "${!RUN[@]}"; do p="$(inferior "$n")"; [ -n "$p" ] && kill -KILL "$p" 2>/dev/null; kill -KILL "${RUN[$n]}" 2>/dev/null; done
  for p in "${TPM[@]}" "${BUS[@]}"; do kill -TERM "$p" 2>/dev/null; done
  if [ "$keep" = 1 ]; then echo "kept: $W"; else rm -rf -- "$W"; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

{ uname -srm; (. /etc/os-release && echo "$PRETTY_NAME"); echo "core_pattern=$pattern catch=$CATCH"
  swtpm --version 2>&1 | head -1; tpm2-abrmd --version 2>&1 | head -1; tpm2_getcap --version 2>&1 | head -1
  command -v dpkg-query >/dev/null && dpkg-query -W -f '${Package} ${Version}\n' tpm2-abrmd 'libglib2.0-0*' 'libtss2-*' swtpm 'libtpms0*' tpm2-tools 2>/dev/null \
    | awk 'NF == 2'
  echo "DURATION=$DURATION BROKERS=$BROKERS CLIENTS=$CLIENTS KILL_PCT=$KILL_PCT"; } | tee "$W/versions.txt"

# ---- one set: swtpm, its bus, its broker
address(){ echo "unix:path=$W/$1/bus"; }
tcti(){ echo "tabrmd:bus_name=com.intel.tss2.Tabrmd.n$1,bus_type=session"; }
as_client(){ local n="$1"; shift; env DBUS_SESSION_BUS_ADDRESS="$(address "$n")" TPM2TOOLS_TCTI="$(tcti "$n")" timeout "$CALL_S" "$@"; }
appears(){ for _ in $(seq 1 50); do [ -S "$1" ] && return 0; sleep 0.2; done; return 1; }
up(){ # $1 set number
  local n="$1" d="$W/$1" broker
  mkdir -p "$d/state" "$d/core"; : > "$d/clients.err"; echo "0 0 0 0" > "$d/count"
  swtpm socket --tpm2 --server "type=unixio,path=$d/tpm.sock" --ctrl "type=unixio,path=$d/tpm.sock.ctrl" --tpmstate "dir=$d/state" \
    --flags not-need-init,startup-clear --log "file=$d/swtpm.log,level=1" "${extra[@]}" > "$d/swtpm.out" 2>&1 &
  TPM[$n]=$!
  appears "$d/tpm.sock" || { echo "set $n: swtpm made no socket: $(tail -3 "$d/swtpm.out" "$d/swtpm.log" 2>/dev/null | tr '\n' ' ')"; return 1; }
  cat > "$d/bus.conf" <<EOF
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path=$d/bus</listen>
  <auth>EXTERNAL</auth>
  <policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy>
</busconfig>
EOF
  dbus-daemon --config-file="$d/bus.conf" --nofork --nopidfile > "$d/bus.log" 2>&1 &
  BUS[$n]=$!
  appears "$d/bus" || { echo "set $n: dbus-daemon made no socket: $(tail -3 "$d/bus.log" | tr '\n' ' ')"; return 1; }
  broker=("$(command -v tpm2-abrmd)" --session "--dbus-name=com.intel.tss2.Tabrmd.n$n" "--tcti=swtpm:path=$d/tpm.sock")
  [ "$(id -u)" = 0 ] && broker+=(--allow-root)
  if [ "$CATCH" = gdb ]; then
    # the ordinary signals pass through: a SIGTERM at the end of the run is not a crash. After a fatal signal gdb goes on
    # to the backtrace and the core; after an ordinary exit those two find no process, and no core is written
    ( cd "$d/core" && exec env DBUS_SESSION_BUS_ADDRESS="$(address "$n")" "${GDB[@]}" -ex "set startup-with-shell off" \
        -ex "handle SIGTERM SIGINT SIGHUP SIGPIPE SIGUSR1 SIGUSR2 nostop noprint pass" -ex run \
        -ex "thread apply all backtrace full" -ex "generate-core-file $d/core/core" --args "${broker[@]}" ) > "$d/abrmd.log" 2>&1 < /dev/null &
  else
    ( cd "$d/core" && ulimit -c unlimited && exec env DBUS_SESSION_BUS_ADDRESS="$(address "$n")" "${broker[@]}" ) > "$d/abrmd.log" 2>&1 < /dev/null &
  fi
  RUN[$n]=$!
  for _ in $(seq 1 60); do as_client "$n" tpm2_getrandom --hex 8 > /dev/null 2>&1 && return 0; sleep 0.5; done
  echo "set $n: its tpm2-abrmd does not answer: $(tail -5 "$d/abrmd.log" | tr '\n' ' ')"; return 1
}

# ---- the load: the short reads a node's services make, one connection each
CALLS=("tpm2_getcap handles-nv-index" "tpm2_getcap properties-variable" "tpm2_getrandom --hex 8" "tpm2_readclock" "tpm2_pcrread sha256:0")
client(){ # $1 set number, $2 the call, $3 yes: killed after some milliseconds
  local call; read -r -a call <<< "${CALLS[$2]}"
  if [ "$3" = yes ]; then
    env DBUS_SESSION_BUS_ADDRESS="$(address "$1")" TPM2TOOLS_TCTI="$(tcti "$1")" timeout -s KILL "0.0$((1 + RANDOM % 9))" "${call[@]}"
    return 0
  fi > /dev/null 2>&1
  as_client "$1" "${call[@]}" > /dev/null 2>> "$W/$1/clients.err"
}
drive(){ # $1 set number: bursts until the time is up or a broker has ended
  local d="$W/$1" bursts=0 ok=0 bad=0 cut=0 size i p pids kill_it
  while [ ! -e "$W/stop" ] && [ "$SECONDS" -lt "$DURATION" ]; do
    size=$((2 + RANDOM % (CLIENTS - 1))); pids=()
    for ((i = 0; i < size; i++)); do
      kill_it=no; [ $((RANDOM % 100)) -lt "$KILL_PCT" ] && kill_it=yes
      if [ "$kill_it" = yes ]; then client "$1" $((RANDOM % ${#CALLS[@]})) yes & cut=$((cut + 1))
      else client "$1" $((RANDOM % ${#CALLS[@]})) no & pids+=($!); fi
    done
    for p in "${pids[@]}"; do if wait "$p"; then ok=$((ok + 1)); else bad=$((bad + 1)); fi; done
    wait                                              # the killed ones too: the burst ends with nobody connected
    bursts=$((bursts + 1))
    echo "$bursts $ok $bad $cut" > "$d/count.new" && mv "$d/count.new" "$d/count"
  done
}
counts(){ cat "$W"/[0-9]*/count | awk '{b+=$1; o+=$2; f+=$3; c+=$4} END {printf "%d bursts, %d clients answered, %d failed, %d killed on purpose", b, o, f, c}'; }

for ((n = 1; n <= BROKERS; n++)); do up "$n" || { keep=1; exit 2; }; done
echo "### $BROKERS broker(s) up, caught by $CATCH; $DURATION s of bursts of 2 to $CLIENTS clients"
SECONDS=0
for ((n = 1; n <= BROKERS; n++)); do drive "$n" & DRIVER[$n]=$!; done
ended=()
while [ "$SECONDS" -lt "$DURATION" ] && [ "${#ended[@]}" = 0 ]; do
  sleep 1
  for ((n = 1; n <= BROKERS; n++)); do kill -0 "${RUN[$n]}" 2>/dev/null || ended+=("$n"); done
  [ $((SECONDS % 30)) = 0 ] && echo "  $SECONDS s: $(counts)"
done
after=$SECONDS
touch "$W/stop"
wait "${DRIVER[@]}"                                   # each client is bounded by CALL_S, so this is too
DRIVER=()
FATAL='received signal SIG(ABRT|SEGV|BUS|ILL|FPE|TRAP)'
if [ "$CATCH" = gdb ]; then                           # a crash in the last seconds: gdb may still be writing its core
  for ((n = 1; n <= BROKERS; n++)); do
    grep -qE "$FATAL" "$W/$n/abrmd.log" || continue
    for _ in $(seq 1 120); do kill -0 "${RUN[$n]}" 2>/dev/null || break; sleep 1; done
  done
fi
ended=(); for ((n = 1; n <= BROKERS; n++)); do kill -0 "${RUN[$n]}" 2>/dev/null || ended+=("$n"); done
echo "### after $after s: $(counts)"

if [ "${#ended[@]}" = 0 ]; then
  answered="$(cat "$W"/[0-9]*/count | awk '{o+=$2} END {print o+0}')"
  [ "$answered" -gt 0 ] || { keep=1; echo "RESULT invalid: no client was ever answered: $(tail -2 "$W/1/clients.err" | tr '\n' ' ')"; exit 2; }
  echo "RESULT no-crash seconds=$after: this shows nothing about whether the bug is there; try a longer DURATION, other CLIENTS, KILL_PCT"
  exit 1
fi

# ---- a broker ended: how, and what is kept of it
keep=1; status=4
for n in "${ended[@]}"; do
  d="$W/$n"; pid="${RUN[$n]}"; signal=""
  wait "$pid"; rc=$?
  if [ "$CATCH" = gdb ]; then signal="$(sed -nE "s/.*$FATAL.*/\1/p" "$d/abrmd.log" | head -1)"
  elif [ "$rc" -gt 128 ]; then
    signal="$(kill -l $((rc - 128)))"
    [[ "$signal" =~ ^(ABRT|SEGV|BUS|ILL|FPE|TRAP)$ ]] || { echo "set $n: ended by SIG$signal, which is not a crash"; signal=""; }
  fi
  if [ -z "$signal" ]; then
    echo "RESULT ended-without-crash set=$n status=$rc swtpm=$(kill -0 "${TPM[$n]}" 2>/dev/null && echo running || echo gone): $(tail -3 "$d/abrmd.log" | tr '\n' ' ')"
    continue
  fi
  core=""
  if [ "$CATCH" = native ] && [ "$native" = coredumpctl ]; then
    for _ in $(seq 1 30); do coredumpctl dump --output="$d/core/core" "$pid" > "$d/coredumpctl.log" 2>&1 && break; sleep 1; done
  fi
  for f in "$d"/core/*; do [ -s "$f" ] && { core="$f"; break; }; done
  : > "$d/backtrace.txt"
  if [ "$CATCH" = gdb ]; then sed -nE "/$FATAL/,\$p" "$d/abrmd.log" > "$d/backtrace.txt"
  elif [ -n "$core" ] && [ "$have_gdb" = yes ]; then
    "${GDB[@]}" -ex "thread apply all backtrace full" "$(command -v tpm2-abrmd)" "$core" > "$d/backtrace.txt" 2>&1 < /dev/null
  fi
  frames="$(grep -cE '^#[0-9]+ ' "$d/backtrace.txt")"
  echo "RESULT crash set=$n signal=SIG$signal seconds=$after core=${core:-MISSING} backtrace=$([ "$frames" -gt 0 ] && echo "$d/backtrace.txt ($frames frames)" || echo MISSING)"
  grep -aE 'ERROR|assertion|Bail out' "$d/abrmd.log" | head -3 | sed 's/^/  /'
  if [ -n "$core" ] && [ "$frames" -gt 0 ]; then status=0; elif [ "$status" != 0 ]; then status=3; fi
done
exit "$status"
