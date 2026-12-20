#!/usr/bin/env bash
# Run as the lab user in the isolated source copy. One invocation = one JSON row.
# Usage: bash run-line-netem.sh TRACE_DIR VERSION PROFILE [seconds] [normal|4/1] [split|down|up] [seed] [payload]
set -euo pipefail
[[ $(uname -s) == Linux && $EUID != 0 ]] || { echo "Use an ordinary Linux account" >&2; exit 1; }
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
root=$(cd "$here/../../.." && pwd -P)
traces=${1:?missing trace directory}
version=${2:?missing version}
profile=${3:?missing profile}
browser=$(command -v "${CHROME:-google-chrome}")
revision=${REVISION:-$(git -C "$root" rev-parse HEAD)}
work=$(mktemp -d "$root/line-netem.XXXXXXXX")
trap '[[ $work == "$root"/line-netem.???????? ]] && rm -rf -- "$work"' EXIT
umask 077
python3 "$here/line_plan.py" "$traces" "$profile" "${4:-600}" "$work/plan.json" \
    --mode netem --rate "${5:-normal}" --direction "${6:-split}" --seed "${7:-61}" --payload "${8:-frontera_console_v2}"
# Only SecureZeroMemory in the two protocol headers needs an OS adapter.
mkdir "$work/include"
printf '%s\n' '#pragma once' '#include <sodium.h>' '#define SecureZeroMemory sodium_memzero' >"$work/include/windows.h"
(
    cd "$root"
    "${CXX:-g++}" -std=c++20 -O2 -pthread -I"$work/include" -include cstring -include limits \
        "$here/line_peer.cpp" native/staff_peer_{transport,records,crypto}.cpp native/staff_{direct_host,rtc_peer}.cpp "$here/played_rtc.cpp" -lsodium -o "$work/line_peer"
    # The loopback-only stand-in has no qualified private interface.
    web/node_modules/.bin/esbuild web/tests/console-line-page.ts --define:qualifiedFronteraProfile=undefined --bundle --platform=browser --target=es2022 --outfile="$work/page.js"
    cd server
    go test -c -o "$work/line.test" ./internal/tunnel
) >&2
# No automatic sudo fallback. The reviewed controller creates its own network
# namespace unconditionally, even if called from an existing isolated shell.
case "${LINE_NS:-user}" in
    user) launch=(unshare --user --map-root-user -- /usr/bin/python3 -I "$here/line_netem.py") ;;
    admin) launch=(sudo -n -- /usr/bin/python3 -I /usr/local/libexec/frontera-line-netem.py) ;;
    *) echo "Expected user or admin" >&2; exit 1 ;;
esac
"${launch[@]}" "$work" "$browser" "$(id -u)" "$(id -g)" "${LINE_NS:-user}" <"$work/plan.json" >"$work/netem.json"
python3 "$here/line_count.py" "$work/plan.json" "$work/record.json" "$version" "$revision" \
    "$("$browser" --version)" --netem "$work/netem.json"
