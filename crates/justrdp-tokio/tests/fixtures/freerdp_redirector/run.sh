#!/bin/sh
# Builds redirector.c and serves until it is stopped. Needs gcc, openssl, pkg-config and
# freerdp3-dev. The servers listen on loopback only.
#
#   ./run.sh PORT DIR [ADDRESS [FQDN]]
#
# DIR takes the build, a throwaway certificate and target.log. PORT redirects while a client
# connects, PORT+1 once its session is active, both to PORT+2, which appends what each client
# connected with to target.log. With ADDRESS, PORT+3 redirects to it, with FQDN as the target's
# name where one is given, and sends nothing else.
set -eu
port=$1
dir=$2
real=${3:-}
fqdn=${4:-}
here=$(cd "$(dirname "$0")" && pwd)

mkdir -p "$dir"
gcc -Wall -Wextra -Wno-deprecated-declarations -O1 "$here/redirector.c" -o "$dir/redirector" \
    $(pkg-config --cflags --libs freerdp3 freerdp-server3 winpr3)
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=target.example.test \
    -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
: >"$dir/target.log"

pids=
trap 'kill $pids 2>/dev/null || true' EXIT
trap 'exit 0' INT TERM

start() {
    listen=$1
    shift
    "$dir/redirector" --port "$listen" --cert "$dir/cert.pem" --key "$dir/key.pem" "$@" &
    pids="$pids $!"
}

for at in connect session; do
    start "$port" --at "$at" --address 127.0.0.1 \
        --fqdn target.example.test --token 3640205228.15629.0000 --user alice --domain CORP \
        --password "sent by the server" --session 7
    port=$((port + 1))
done
start "$port" --report "$dir/target.log"
if [ -n "$real" ]; then
    start $((port + 1)) --at connect --address "$real" ${fqdn:+--fqdn "$fqdn"}
fi
# RDSTLS: PORT+4 redirects to PORT+5, which takes only the sign-in it was sent; PORT+6 does so with
# the certificate of another server.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=target.example.test \
    -keyout "$dir/other-key.pem" -out "$dir/other-cert.pem" 2>/dev/null
start_rdstls() {
    start "$@" --user alice --domain CORP --password "encrypted for the target" --guid RmFrZUd1aWQ=
}
start_rdstls $(($1 + 4)) --at connect --address 127.0.0.1 --fqdn target.example.test \
    --target-cert "$dir/cert.pem"
start_rdstls $(($1 + 5)) --report "$dir/target.log"
start_rdstls $(($1 + 6)) --at connect --address 127.0.0.1 --fqdn target.example.test \
    --target-cert "$dir/other-cert.pem"
echo "serving from port $1"
wait
