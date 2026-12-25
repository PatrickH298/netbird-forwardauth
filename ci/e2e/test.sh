#!/usr/bin/env bash
# Runs the image in a real NetBird network, behind a real Traefik
# (compose.yaml), and visits services from devices that may and may not open
# them.
#
# Usage: test.sh IMAGE [VERSION], by default the version in version.go
set -euo pipefail

export IMAGE="$1"
cd "$(dirname "$0")"
version="${2:-$(sed -nE 's/^const version = "(.*)"$/\1/p' ../../version.go)}"
FILES=$(mktemp -d)
export FILES
chmod 0755 "$FILES"
failures=0

cleanup() {
  if [ "$failures" -ne 0 ] || [ "${finished:-}" != yes ]; then
    docker compose logs --no-color --tail 60 netbird server traefik forwardauth || true
  fi
  docker compose down --volumes --timeout 1 >/dev/null 2>&1 || true
  rm -rf "$FILES"
}
trap cleanup EXIT

check() { # check LABEL WANT GOT
  if [ "$2" = "$3" ]; then
    echo "ok   $1 ($3)"
  else
    echo "FAIL $1: expected '$2', got '$3'"
    failures=$((failures + 1))
  fi
}

docker_ip() { docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(docker compose ps -q "$1")"; }
fetch() { curl --silent --noproxy '*' --max-time 10 "$@"; }
api() { # api METHOD PATH [BODY]
  fetch --show-error --fail-with-body -X "$1" -H "Authorization: Token $token" -H 'Content-Type: application/json' \
    ${3:+--data "$3"} "http://$netbird/api$2"
}
peer() { api GET /peers | jq -c --arg name "$1" '.[] | select(.hostname == $name)'; }

# visit DEVICE HOST [WGET_ARGS...]: the status Traefik answers with.
visit() {
  local device="$1" host="$2" out; shift 2
  out=$(docker compose exec -T "$device" \
    wget -S -T 3 -O /dev/null --header "Host: $host" "$@" "http://$server_ip/" 2>&1 || true)
  sed -nE 's#^ *HTTP/1\.1 ([0-9]{3}).*#\1#p' <<<"$out" | tail -1
}

# eventually WANT DEVICE HOST: like visit, until it is WANT or 25 s pass, as a
# new device takes a moment to connect, and the helper asks every 10 s.
eventually() {
  local want="$1" got="" until=$((SECONDS + 25)); shift
  while [ "$SECONDS" -lt "$until" ]; do
    got=$(visit "$@")
    if [ "$got" = "$want" ]; then break; fi
    sleep 0.5
  done
  echo "$got"
}

check "--version" "netbird-forwardauth $version" "$(docker run --rm "$IMAGE" --version)"

echo "--- the network"
docker compose up --detach --quiet-pull netbird 2>&1 | tail -1
netbird=$(docker_ip netbird)
for _ in $(seq 1 60); do fetch --fail -o /dev/null "http://$netbird/api/instance" && break; sleep 0.5; done
admin=$(fetch -H 'Content-Type: application/json' "http://$netbird/api/setup" \
  --data '{"email": "admin@example.com", "name": "Admin", "password": "for-this-test-only", "create_pat": true}')
token=$(jq -er .personal_access_token <<<"$admin")

# The helper's own token may only read (README.md, "Setup").
reader=$(api POST /users '{"name": "forwardauth", "role": "auditor", "is_service_user": true, "auto_groups": []}' | jq -er .id)
api POST "/users/$reader/tokens" '{"name": "forwardauth", "expires_in": 1}' | jq -er .plain_token > "$FILES/token"
chmod 0644 "$FILES"/*

# NetBird starts with a rule that lets every device reach every other, so only
# the helper keeps them out here.
default=$(api GET /policies | jq -er '.[0].id')
all=$(api GET /groups | jq -er '.[] | select(.name == "All") | .id')
group() { api POST /groups "{\"name\": \"$1\"}" | jq -er .id; }
family=$(group family)
readers=$(group readers)
admins=$(group admins)
servers=$(group servers)
rule() { # rule NAME GROUP ENABLED DESCRIPTION: a policy as the dashboard writes it
  jq -nc --arg name "$1" --arg group "$2" --argjson enabled "$3" --arg description "$4" --arg servers "$servers" \
    '{name: $name, description: $description, enabled: $enabled, source_posture_checks: [],
      rules: [{name: $name, enabled: $enabled, action: "accept", bidirectional: false, protocol: "tcp",
               ports: ["80"], sources: [$group], destinations: [$servers]}]}'
}
family_rule=$(api POST /policies "$(rule family "$family" true $'For the family.\nservices: tv')" | jq -er .id)
readers_rule=$(api POST /policies "$(rule readers "$readers" true 'services: read')" | jq -er .id)
api POST /policies "$(rule admins "$admins" true 'services: *')" >/dev/null
api POST /policies "$(rule everyone "$all" true 'services: speed')" >/dev/null
key() { # key NAME [GROUP...]
  local name="$1"; shift
  api POST /setup-keys "$(jq -nc --arg name "$name" '{name: $name, type: "one-off", expires_in: 86400, usage_limit: 1, auto_groups: $ARGS.positional}' --args "$@")" |
    jq -er .key
}
KEY_SERVER=$(key server "$servers")
KEY_ADMIN=$(key admin "$admins")
KEY_USER=$(key user "$family" "$readers")
KEY_GUEST=$(key guest)
export KEY_SERVER KEY_ADMIN KEY_USER KEY_GUEST
docker compose up --detach --quiet-pull 2>&1 | tail -1
for _ in $(seq 1 60); do [ "$(api GET /peers | jq length)" = 4 ] && break; sleep 0.5; done
server_ip=$(peer server | jq -er .ip)
admin_ip=$(peer admin | jq -er .ip)

echo "--- visits"
check "admin opens tv"                    200 "$(eventually 200 admin tv.example.com)"
if [ "$failures" -ne 0 ]; then
  echo "the admin cannot open anything, so the rest would prove nothing"
  exit 1
fi
check "admin opens vault"                 200 "$(visit admin vault.example.com)"
check "user opens tv"                     200 "$(eventually 200 user tv.example.com)"
check "user opens read, by another group" 200 "$(visit user read.example.com)"
check "user is refused vault"             403 "$(visit user vault.example.com)"
check "user claims the admin's address"   403 "$(visit user vault.example.com --header "X-Forwarded-For: $admin_ip")"
check "user claims to visit tv"           403 "$(visit user vault.example.com --header "X-Forwarded-Host: tv.example.com")"
check "guest opens speed, as everyone"    200 "$(eventually 200 guest speed.example.com)"
check "guest is refused tv"               403 "$(visit guest tv.example.com)"

# From outside the network, by the server's address in Docker's.
netbird_ip="$server_ip"
server_ip=$(docker_ip server)
check "visit from outside the network"    403 "$(visit admin tv.example.com)"
server_ip="$netbird_ip"

echo "--- over IPv6"
forwardauth=$(docker_ip forwardauth)
opens() { fetch -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: $1" -H "X-Forwarded-Host: $2" "http://$forwardauth:8080/auth"; }
user_ip6=$(peer user | jq -er .ipv6)
check "user opens tv"                     200 "$(opens "$user_ip6" tv.example.com)"
check "user is refused vault"             403 "$(opens "$user_ip6" vault.example.com)"

echo "--- a change to a group"
api PUT "/groups/$family" '{"name": "family", "peers": []}' >/dev/null
check "user loses tv"                     403 "$(eventually 403 user tv.example.com)"
check "user keeps read"                   200 "$(visit user read.example.com)"

echo "--- a change to a rule"
api PUT "/policies/$readers_rule" "$(rule readers "$readers" true 'services: read, music')" >/dev/null
check "user gets music"                   200 "$(eventually 200 user music.example.com)"
api PUT "/policies/$readers_rule" "$(rule readers "$readers" true 'services: read; music')" >/dev/null
check "a mistake in it takes read away"   403 "$(eventually 403 user read.example.com)"
api PUT "/policies/$readers_rule" "$(rule readers "$readers" false 'services: read')" >/dev/null
api PUT "/policies/$family_rule" "$(rule family "$readers" true 'services: tv')" >/dev/null
check "a rule for another group"          200 "$(eventually 200 user tv.example.com)"
check "a rule that is off opens nothing"  403 "$(visit user read.example.com)"
api PUT "/policies/$readers_rule" "$(rule readers "$readers" true 'services: read')" >/dev/null
check "and back on"                       200 "$(eventually 200 user read.example.com)"
api DELETE "/policies/$family_rule" >/dev/null
check "a deleted rule opens nothing"      403 "$(eventually 403 user tv.example.com)"

# With the network's own rules alone, as they are meant to be used.
api DELETE "/policies/$default" >/dev/null
sleep 3
check "user still opens read"             200 "$(eventually 200 user read.example.com)"

echo "--- the container"
id=$(docker compose ps -q forwardauth)
health() { docker inspect --format '{{.State.Health.Status}}' "$id"; }
docker compose stop --timeout 1 netbird 2>/dev/null
sleep 11
check "without the server, user keeps read" 200 "$(visit user read.example.com)"
check "and is still refused tv"             403 "$(visit user tv.example.com)"
check "and the helper is healthy"           healthy "$(health)"
start=$(date +%s)
docker compose stop --timeout 30 forwardauth 2>/dev/null
check "stops on SIGTERM" 0 "$(docker inspect --format '{{.State.ExitCode}}' "$id")"
check "stops within 6 s" yes "$([ $(($(date +%s) - start)) -le 6 ] && echo yes || echo no)"

finished=yes
if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed"
  exit 1
fi
echo "all checks passed"
