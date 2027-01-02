# shellcheck shell=sh
# Shared runner for compiled C unit tests (cagentlib_run, capp_run,
# clib_run, ctrapdlib_run).

SNMP_TEST_TIMEOUT=${SNMP_TEST_TIMEOUT:=60}
outputfile="/tmp/snmp-unit-test-$(basename "$1")"
fifo="${outputfile}.fifo"

rm -rf "${outputfile}" "${outputfile}.rc" "${outputfile}.done" \
    "${outputfile}.timeout" "${fifo}"

mkfifo "${fifo}" || exit 1
tee "${outputfile}" <"${fifo}" &
tee_pid=$!

cmd_pid=
timer_pid=
# shellcheck disable=SC2329
cleanup() {
    trap - INT TERM HUP
    if [ -n "$timer_pid" ]; then
        kill -TERM "$timer_pid" 2>/dev/null
    fi
    if [ -n "$cmd_pid" ]; then
        kill -TERM -"$cmd_pid" 2>/dev/null
        kill -TERM "$cmd_pid" 2>/dev/null
        kill -KILL -"$cmd_pid" 2>/dev/null
        kill -KILL "$cmd_pid" 2>/dev/null
        wait "$cmd_pid" 2>/dev/null
    fi
    if [ -n "$timer_pid" ]; then
        wait "$timer_pid" 2>/dev/null
    fi
    kill -TERM "$tee_pid" 2>/dev/null
    wait "$tee_pid" 2>/dev/null
    rm -rf "${outputfile}.done" "${outputfile}.timeout" "${fifo}"
    exit 1
}
trap cleanup INT TERM HUP

# Put the test in its own process group so timeouts also terminate
# forked helper children (such as in T111smux_cagentlib).
# shellcheck disable=SC2086,SC2154
perl -e 'setpgrp(0, 0); exec @ARGV or die "exec: $!\n"' -- \
    ${DYNAMIC_ANALYZER} "${builddir}/libtool" --mode=execute "$1" \
    >"${fifo}" 2>&1 &
cmd_pid=$!

(
    stop=0
    sleep_pid=
    trap 'stop=1; if [ -n "$sleep_pid" ]; then kill "$sleep_pid" 2>/dev/null; fi' TERM
    if [ "$stop" = 1 ]; then
        exit 0
    fi
    sleep "$SNMP_TEST_TIMEOUT" &
    sleep_pid=$!
    if [ "$stop" = 1 ]; then
        kill "$sleep_pid" 2>/dev/null
        exit 0
    fi
    wait "$sleep_pid" 2>/dev/null || exit 0
    if [ "$stop" = 1 ]; then
        exit 0
    fi
    if mkdir "${outputfile}.done" 2>/dev/null; then
        if ! kill -0 "$cmd_pid" 2>/dev/null; then
            exit 0
        fi
        if ! ps -A -o pid,ppid,pgid,wchan,args 2>/dev/null |
            awk -v pgid="$cmd_pid" '
                NR == 1 { print; next }
                $3 == pgid { print; found = 1 }
                END { exit !found }
            ' >"${outputfile}.timeout" 2>/dev/null; then
            ps -o pid,ppid,pgid,wchan,args -p "$cmd_pid" \
                >"${outputfile}.timeout" 2>/dev/null ||
                : >"${outputfile}.timeout"
        fi
        kill -TERM -"$cmd_pid" 2>/dev/null
        kill -TERM "$cmd_pid" 2>/dev/null
        if [ "$stop" = 1 ]; then
            exit 0
        fi
        sleep 1 &
        sleep_pid=$!
        if [ "$stop" = 1 ]; then
            kill "$sleep_pid" 2>/dev/null
            exit 0
        fi
        wait "$sleep_pid" 2>/dev/null || exit 0
        if [ "$stop" = 1 ]; then
            exit 0
        fi
        kill -KILL -"$cmd_pid" 2>/dev/null
        kill -KILL "$cmd_pid" 2>/dev/null
    fi
) </dev/null >/dev/null 2>&1 &
timer_pid=$!

wait "$cmd_pid"
rc=$?
cmd_pid=
if mkdir "${outputfile}.done" 2>/dev/null; then
    kill -TERM "$timer_pid" 2>/dev/null
fi
wait "$timer_pid" 2>/dev/null
timer_pid=
wait "$tee_pid" 2>/dev/null
trap - INT TERM HUP

if [ -f "${outputfile}.timeout" ]; then
    {
        sed 's/^/# /' "${outputfile}.timeout"
        echo "not ok - Test timed out after ${SNMP_TEST_TIMEOUT}s"
    } | tee -a "${outputfile}"
    rc=124
fi

echo "$rc" >"${outputfile}.rc"
rm -rf "${outputfile}.done" "${outputfile}.timeout" "${fifo}"
if [ "$rc" = 0 ] && [ "$SNMP_SAVE_TMPDIR" != "xyes" ]; then
    rm -f "${outputfile}" "${outputfile}.rc"
fi
exit "$rc"
