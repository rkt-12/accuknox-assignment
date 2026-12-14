#!/usr/bin/env bash
# End-to-end check for part 2. Build first (make build), then run as root:
#   sudo scripts/test_proc_filter.sh
# A copy of nc named "myprocess" is the restricted process; plain nc is not.
set -u
cd "$(dirname "$0")/.."

ALLOWED=4040
OTHER=9090

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
[ -x bin/proc-filter ] || { echo "bin/proc-filter missing, run: make build"; exit 1; }

cp "$(readlink -f "$(command -v nc)")" /tmp/myprocess
bin/proc-filter -proc myprocess -port "$ALLOWED" 2>/tmp/proc-filter.log &
FILTER=$!
PIDS="$FILTER"
trap 'kill $PIDS 2>/dev/null; rm -f /tmp/myprocess' EXIT
sleep 1

fails=0
check() { # check <want ok|blocked> <description> <command...>
	local want=$1 desc=$2
	shift 2
	if "$@" >/dev/null 2>&1; then got=ok; else got=blocked; fi
	if [ "$got" = "$want" ]; then
		echo "PASS  $desc -> $got"
	else
		echo "FAIL  $desc -> $got (want $want)"
		fails=$((fails + 1))
	fi
}

# A listener that is still up after 1s was allowed to bind.
listens() { timeout 1 "$1" -l 127.0.0.1 "$2"; [ $? = 124 ]; }

check ok      "myprocess listens on $ALLOWED"      listens /tmp/myprocess "$ALLOWED"
check blocked "myprocess listens on $OTHER"        listens /tmp/myprocess "$OTHER"
check ok      "nc listens on $OTHER"               listens nc "$OTHER"

# Plain nc servers on both ports for the connect checks.
nc -lk 127.0.0.1 "$ALLOWED" >/dev/null & PIDS="$PIDS $!"
nc -lk 127.0.0.1 "$OTHER" >/dev/null & PIDS="$PIDS $!"
sleep 0.5

check ok      "myprocess connects to $ALLOWED"     /tmp/myprocess -z -w2 127.0.0.1 "$ALLOWED"
check blocked "myprocess connects to $OTHER"       /tmp/myprocess -z -w2 127.0.0.1 "$OTHER"
check ok      "nc connects to $OTHER"              nc -z -w2 127.0.0.1 "$OTHER"

kill "$FILTER"; wait "$FILTER" 2>/dev/null
check ok      "myprocess connects to $OTHER after filter stops" /tmp/myprocess -z -w2 127.0.0.1 "$OTHER"

echo "$fails failure(s)"
[ "$fails" = 0 ]
