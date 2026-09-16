#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only

exec >"/proc/self/fd/$1"
shift

RUN_DIR="/var/run/homeproxy"
config_file="$RUN_DIR/node-test-$$.json"
log_file="$RUN_DIR/node-test-$$.log"

fail() {
	# Discard any partial response written by wget.
	printf '{"_error":"%s"}\n' "$1" >/proc/self/fd/1
	exit 0
}

cleanup() {
	trap '' HUP INT TERM
	for pid in "$job_pid" "$test_pid"; do
		[ -n "$pid" ] || continue
		kill "$pid" 2>/dev/null
		wait "$pid" 2>/dev/null
	done
	rm -f "$config_file" "$log_file"
}

# Waiting on a background child lets the shell handle cancellation immediately.
run() {
	"$@" &
	job_pid=$!
	[ -z "$cancelled" ] || exit 1
	wait "$job_pid"
	local status=$?
	job_pid=
	return "$status"
}

umask 077
mkdir -p "$RUN_DIR" || fail runtime_dir
exec 9>"$RUN_DIR/node-test.lock"
flock -n 9 || fail busy

trap cleanup EXIT
trap 'cancelled=1; [ -z "$job_pid" ] || exit 1' HUP INT TERM

run /etc/homeproxy/scripts/generate_client.uc latency-test "$$" "$@" >/dev/null 2>&1 || fail generate
run /usr/bin/sing-box check -c "$config_file" >/dev/null 2>&1 || fail invalid_config

: >"$log_file"
/usr/bin/sing-box run --disable-color -c "$config_file" >/dev/null 2>&1 &
test_pid=$!

for i in 1 2 3 4 5; do
	kill -0 "$test_pid" 2>/dev/null || break
	port="$(sed -n 's/.*restful api listening at 127\.0\.0\.1:\([0-9][0-9]*\).*/\1/p' "$log_file" | tail -n 1)"
	[ -n "$port" ] && break
	run sleep 1
done
[ -n "$port" ] || fail controller_start

url='https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204'
run /usr/bin/wget -qO- -T 8 "http://127.0.0.1:$port/group/latency-test/delay?url=$url&timeout=5000" || fail request_failed
