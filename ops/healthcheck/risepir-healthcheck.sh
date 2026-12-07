#!/bin/sh
# Out-of-process health probe for the RisePIR server (ADR-0072, #70).
# Run every minute by risepir-healthcheck.timer; docs/deploy.md "Monitoring and
# alerting" has the install and the meaning of each verdict.
#
#   risepir-healthcheck.sh             probe http://127.0.0.1:8645/healthz
#   risepir-healthcheck.sh --notify T  send the alert text T and exit (used by
#                                      risepir-alert@.service for OnFailure=)
#
# Alerts when /healthz is not `200 ok ...` (a 503 verdict, an unexpected body,
# or no answer at all) and, rate-limited, when `degraded=` names an
# integrity-relevant reason. Exit status: 0 healthy (degraded included), 1 not.
#
# The alert goes to $ALERT_CMD, a shell command from /etc/risepir/alert.env,
# run as `sh -c "$ALERT_CMD" risepir-alert "<text>"`: the text is "$1", in the
# environment as $ALERT_MESSAGE and on stdin. Always quote "$1". No secret
# lives in this repo; the webhook URL lives in alert.env.
#
# Environment (all optional except ALERT_CMD for an alert to leave the host):
#   RISEPIR_HEALTH_PORT    port of the server's HTTP listener (8645)
#   DOWN_REPEAT_MINUTES    repeat a still-failing verdict at most this often (60)
#   DEGRADED_REPEAT_MINUTES  same for a degraded reason (1440)
#   STATE_DIRECTORY        where the rate-limit stamps live (set by systemd)
set -eu

PORT=${RISEPIR_HEALTH_PORT:-8645}
STATE=${STATE_DIRECTORY:-${TMPDIR:-/tmp}/risepir-healthcheck}
DOWN_REPEAT=${DOWN_REPEAT_MINUTES:-60}
DEGRADED_REPEAT=${DEGRADED_REPEAT_MINUTES:-1440}
# degraded= reasons that matter for integrity, as opposed to catch-up noise.
INTEGRITY="quarantine reference_behind crosscheck_dark journal_broken"

send() {
    msg="risepir@$(uname -n): $1"
    printf 'risepir-healthcheck: %s\n' "$msg" >&2
    if [ -z "${ALERT_CMD:-}" ]; then
        echo 'risepir-healthcheck: ALERT_CMD is unset, nothing sent' >&2
        return 0
    fi
    printf '%s\n' "$msg" | ALERT_MESSAGE=$msg sh -c "$ALERT_CMD" risepir-alert "$msg" ||
        echo 'risepir-healthcheck: ALERT_CMD failed' >&2
}

# due NAME KEYS MINUTES: succeed (and record it) when an alert of kind NAME
# should go out now: none sent yet, MINUTES elapsed, or KEYS (comma list) has
# an item the previous alert did not carry.
due() {
    f=$STATE/$1
    now=$(date +%s)
    last=0
    seen=
    if [ -r "$f" ]; then read -r last seen <"$f" || :; fi
    case $last in '' | *[!0-9]*) last=0 ;; esac
    go=0
    [ $((now - last)) -ge $(($3 * 60)) ] && go=1
    for k in $(printf '%s' "$2" | tr ',' ' '); do
        case ",$seen," in *",$k,"*) ;; *) go=1 ;; esac
    done
    [ "$go" = 1 ] || return 1
    printf '%s %s\n' "$now" "$2" >"$f"
}

if [ "${1:-}" = --notify ]; then
    send "${2:?usage: --notify TEXT}"
    exit 0
fi

mkdir -p "$STATE"
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
# No -f: a 503 carries the verdict in its body, which is what the alert quotes.
code=$(curl -sS --max-time 20 -o "$tmp" -w '%{http_code}' "http://127.0.0.1:$PORT/healthz") || code=000
# Only these two lines of the body ever leave this script.
first=$(head -n 1 "$tmp" | tr -cd '[:print:]' | cut -c1-200)
degraded=$(sed -n 's/^degraded=//p' "$tmp" | head -n 1 | tr -cd 'A-Za-z0-9_,')

case "$code:$first" in
200:'ok '*)
    rm -f "$STATE/down"
    echo "risepir-healthcheck: $first degraded=${degraded:-none}"
    hit=
    for r in $INTEGRITY; do
        case ",$degraded," in *",$r,"*) hit=${hit:+$hit,}$r ;; esac
    done
    if [ -n "$hit" ] && due degraded "$hit" "$DEGRADED_REPEAT"; then
        send "healthy but degraded=$degraded ($first)"
    fi
    exit 0
    ;;
000:*)
    key=unreachable
    what='/healthz unreachable'
    ;;
*)
    key=$(printf '%s' "$first" | awk '{print $2}' | tr -c 'A-Za-z0-9_,' _)
    : "${key:=http_$code}"
    what="/healthz $code: ${first:-empty body} degraded=${degraded:-none}"
    ;;
esac
if due down "$key" "$DOWN_REPEAT"; then
    send "$what"
else
    echo "risepir-healthcheck: $what (alert suppressed, repeat window)" >&2
fi
exit 1
