#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf 'Frontera VM: %s\n' "$1" >&2
    exit 1
}

is_tailnet_ipv4() {
    [[ $1 =~ ^100\.(6[4-9]|[789][0-9]|1[01][0-9]|12[0-7])\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]] &&
        (( BASH_REMATCH[2] <= 255 && BASH_REMATCH[3] <= 255 ))
}

lookup_login() {
    timeout 10s tailscale whois --json "$1" 2>/dev/null |
        jq -er '.UserProfile.LoginName | strings' 2>/dev/null
}

[[ $# == 5 ]] || fail 'Expected duration, viewer origin and three device addresses.'
minutes=$1
viewer_origin=$2
viewer_ip=$3
viewer_ip6=$4
host_ip=$5

[[ $minutes =~ ^[1-9][0-9]{1,2}$ ]] && (( 15 <= minutes && minutes <= 120 )) ||
    fail 'The duration must be 15 to 120 minutes.'
label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
[[ $viewer_origin =~ ^https://$label\.$label\.ts\.net:8443$ ]] || fail 'Invalid viewer origin.'
is_tailnet_ipv4 "$viewer_ip" && is_tailnet_ipv4 "$host_ip" && [[ $viewer_ip != "$host_ip" ]] ||
    fail 'Expected distinct desktop and laptop Tailscale IPv4 addresses.'
[[ $viewer_ip6 =~ ^fd7a:115c:a1e0:[0-9a-f:]{1,24}$ ]] || fail 'Invalid laptop Tailscale IPv6 address.'

relay_ip=$(timeout 10s tailscale ip -4 2>/dev/null) || fail 'Unable to read the VM Tailscale address.'
is_tailnet_ipv4 "$relay_ip" && [[ $relay_ip != "$host_ip" && $relay_ip != "$viewer_ip" ]] ||
    fail 'Expected a distinct VM Tailscale IPv4 address.'
host_login=$(lookup_login "$host_ip") || fail 'Tailscale could not verify the desktop identity.'
viewer_login=$(lookup_login "$viewer_ip") || fail 'Tailscale could not verify the laptop identity.'
export LC_ALL=C
[[ $host_login =~ ^[[:graph:]]{1,254}$ && $host_login != *,* && $viewer_login == "$host_login" ]] ||
    fail 'The two devices must belong to the same Tailscale user.'
export FRONTERA_VIEWER_LOGIN="$viewer_login"

server_pid=''
control_pid=''
stop_children() {
    if [[ -n $control_pid ]]; then
        kill -TERM "$control_pid" 2>/dev/null || :
        wait "$control_pid" 2>/dev/null || :
    fi
    if [[ -n $server_pid ]]; then
        kill -TERM "$server_pid" 2>/dev/null || :
        wait "$server_pid" 2>/dev/null || :
    fi
}
trap stop_children EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

timeout --signal=TERM --kill-after=10s "${minutes}m" ./frontera-lab \
    -listen 127.0.0.1:47163 -test-turn=false -viewer-listen 127.0.0.1:47164 \
    -viewer-origin "$viewer_origin" -viewer-ip "$viewer_ip" -viewer-ip6 "$viewer_ip6" \
    -host-ip "$host_ip" -relay-ip "$relay_ip" &
server_pid=$!

# The SSH input pipe stays open while the Windows starter owns the lab.
exec 3<&0
(
    while IFS= read -r _; do :; done
    kill -TERM "$server_pid" 2>/dev/null || :
) <&3 &
control_pid=$!
exec 3<&-

result=0
wait "$server_pid" || result=$?
server_pid=''
case $result in
    0|124) exit 0 ;;
    *) fail 'The lab server exited unexpectedly.' ;;
esac
