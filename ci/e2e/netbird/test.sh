#!/usr/bin/env bash
# Runs the image against a real NetBird server with one device, and asks it what
# that device may open, as Traefik would. ../test.sh has the whole chain, with
# Tailscale; what differs with NetBird is only where the devices come from.
#
# Usage: test.sh IMAGE
set -euo pipefail

export IMAGE="$1"
cd "$(dirname "$0")"
FILES=$(mktemp -d)
export FILES
chmod 0755 "$FILES"
failures=0

cleanup() {
  if [ "$failures" -ne 0 ] || [ "${finished:-}" != yes ]; then
    docker compose logs --no-color --tail 60 || true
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

address() { docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(docker compose ps -q "$1")"; }
fetch() { curl --silent --noproxy '*' --max-time 10 "$@"; }
api() { # api METHOD PATH [BODY]
  fetch --show-error --fail-with-body -X "$1" -H "Authorization: Token $token" -H 'Content-Type: application/json' \
    ${3:+--data "$3"} "http://$server/api$2"
}
opens() { # opens ADDRESS HOST: the status the helper answers with
  fetch -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: $1" -H "X-Forwarded-Host: $2" "http://$helper:8080/auth" || true
}
eventually() { # eventually WANT ADDRESS HOST: until it is WANT or 25 s pass, as the helper asks every 10 s
  local want="$1" got="" until=$((SECONDS + 25)); shift
  while [ "$SECONDS" -lt "$until" ]; do
    got=$(opens "$@")
    if [ "$got" = "$want" ]; then break; fi
    sleep 0.5
  done
  echo "$got"
}

docker compose up --detach --quiet-pull netbird 2>&1 | tail -1
server=$(address netbird)
for _ in $(seq 1 60); do fetch --fail -o /dev/null "http://$server/api/instance" && break; sleep 0.5; done

admin=$(fetch -H 'Content-Type: application/json' "http://$server/api/setup" \
  --data '{"email": "admin@example.com", "name": "Admin", "password": "for-this-test-only", "create_pat": true}')
token=$(jq -er .personal_access_token <<<"$admin")

# The helper's own token may only read (README.md, "NetBird").
reader=$(api POST /users '{"name": "forwardauth", "role": "auditor", "is_service_user": true, "auto_groups": []}' | jq -er .id)
api POST "/users/$reader/tokens" '{"name": "forwardauth", "expires_in": 1}' | jq -er .plain_token > "$FILES/token"
echo '{"family": {"hosts": ["tv"]}, "admins": {"hosts": ["*"]}}' > "$FILES/rules.json"
chmod 0644 "$FILES"/*

family=$(api POST /groups '{"name": "family"}' | jq -er .id)
SETUP_KEY=$(api POST /setup-keys \
  "{\"name\": \"phone\", \"type\": \"one-off\", \"expires_in\": 86400, \"usage_limit\": 1, \"auto_groups\": [\"$family\"]}" | jq -er .key)
export SETUP_KEY
docker compose up --detach --quiet-pull 2>&1 | tail -1
helper=$(address forwardauth)

for _ in $(seq 1 60); do
  peer=$(api GET /peers | jq -c '.[0] // empty')
  [ -n "$peer" ] && break
  sleep 0.5
done
ip=$(jq -r .ip <<<"$peer")
ip6=$(jq -r '.ipv6 // empty' <<<"$peer")

check "the device opens tv"             200 "$(eventually 200 "$ip" tv.example.com)"
check "the device opens tv over IPv6"   200 "$(opens "$ip6" tv.example.com)"
check "the device is refused vault"     403 "$(opens "$ip" vault.example.com)"
check "another address is refused tv"   403 "$(opens 192.0.2.1 tv.example.com)"

docker compose stop --timeout 1 netbird 2>/dev/null
sleep 11
check "without the server, still opens tv" 200 "$(opens "$ip" tv.example.com)"
check "and is still refused vault"         403 "$(opens "$ip" vault.example.com)"
health() { docker inspect --format '{{.State.Health.Status}}' "$(docker compose ps -q forwardauth)"; }
check "and is healthy"                     healthy "$(health)"

finished=yes
if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed"
  exit 1
fi
echo "all checks passed"
