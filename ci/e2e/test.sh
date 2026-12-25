#!/usr/bin/env bash
# Runs the image in a real tailnet, behind a real Traefik (compose.yaml), and
# visits services from devices that may and may not open them.
#
# Usage: test.sh IMAGE [VERSION], by default the version in version.go
set -euo pipefail

export IMAGE="$1"
cd "$(dirname "$0")"
version="${2:-$(sed -nE 's/^const version = "(.*)"$/\1/p' ../../version.go)}"
POLICY_DIR=$(mktemp -d)
export POLICY_DIR
chmod 0755 "$POLICY_DIR"
failures=0

cleanup() {
  if [ "$failures" -ne 0 ] || [ "${finished:-}" != yes ]; then
    docker compose logs --no-color --tail 60 headscale server traefik forwardauth || true
  fi
  docker compose down --volumes --timeout 1 >/dev/null 2>&1 || true
  rm -rf "$POLICY_DIR"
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

headscale() { docker compose exec -T headscale headscale "$@"; }

# visit DEVICE HOST [WGET_ARGS...]: the status Traefik answers with.
visit() {
  local device="$1" host="$2" out; shift 2
  out=$(docker compose exec -T "$device" \
    wget -S -T 3 -O /dev/null --header "Host: $host" "$@" "http://$server_ip/" 2>&1 || true)
  sed -nE 's#^ *HTTP/1\.1 ([0-9]{3}).*#\1#p' <<<"$out" | tail -1
}

# eventually WANT DEVICE HOST: like visit, until it is WANT or 15 s pass, as a
# new device or a changed policy takes a moment to arrive, and the helper
# remembers the old one for 5 s.
eventually() {
  local want="$1" got="" until=$((SECONDS + 15)); shift
  while [ "$SECONDS" -lt "$until" ]; do
    got=$(visit "$@")
    if [ "$got" = "$want" ]; then break; fi
    sleep 0.5
  done
  echo "$got"
}

set_policy() { # set_policy SED_EXPRESSION
  sed -E "$1" policy.hujson > "$POLICY_DIR/policy.hujson"
  chmod 0644 "$POLICY_DIR/policy.hujson"
}

check "--version" "tailscale-forwardauth $version" "$(docker run --rm "$IMAGE" --version)"

set_policy ''
docker compose up --detach --quiet-pull 2>&1 | tail -3

echo "--- joining the devices"
join() { # join DEVICE KEY_ARGS...
  local device="$1" key; shift
  key=$(headscale preauthkeys create --output json "$@" | jq -r .key)
  docker compose exec -T "$device" \
    tailscale up --login-server http://headscale:8080 --auth-key "$key" --hostname "$device" --timeout 30s \
    --accept-dns=false # keeps the container's own resolver, which Traefik needs
}
for user in admin user guest; do
  headscale users create "$user" >/dev/null
done
user_id() { headscale users list --output json | jq -r --arg name "$1" '.[] | select(.name == $name) | .id'; }
join server --tags tag:server &
join television --tags tag:television &
for user in admin user guest; do
  join "$user" --user "$(user_id "$user")" &
done
for job in $(jobs -p); do wait "$job"; done
server_ip=$(docker compose exec -T server tailscale ip -4)
admin_ip=$(docker compose exec -T admin tailscale ip -4)

echo "--- visits"
check "admin opens tv"                    200 "$(eventually 200 admin tv.example.com)"
if [ "$failures" -ne 0 ]; then
  echo "the admin cannot open anything, so the rest would prove nothing"
  exit 1
fi
check "admin opens vault"                 200 "$(visit admin vault.example.com)"
check "user opens tv"                     200 "$(eventually 200 user tv.example.com)"
check "user opens read, by another rule"  200 "$(visit user read.example.com)"
check "user is refused vault"             403 "$(visit user vault.example.com)"
check "user claims the admin's address"   403 "$(visit user vault.example.com --header "X-Forwarded-For: $admin_ip")"
check "user claims to visit tv"           403 "$(visit user vault.example.com --header "X-Forwarded-Host: tv.example.com")"
check "tagged television opens tv"        200 "$(eventually 200 television tv.example.com)"
check "tagged television is refused vault" 403 "$(visit television vault.example.com)"
check "guest is refused tv"               403 "$(eventually 403 guest tv.example.com)"

# From outside the tailnet, by the server's address in the Docker network.
tailnet_ip="$server_ip"
server_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(docker compose ps -q server)")
check "visit from outside the tailnet"    403 "$(visit admin tv.example.com)"
server_ip="$tailnet_ip"

echo "--- changes to the policy"
set_policy '/group:users.*"tv"/d'
docker compose kill --signal HUP headscale 2>/dev/null
check "user loses tv"                     403 "$(eventually 403 user tv.example.com)"
check "user keeps read"                   200 "$(visit user read.example.com)"
set_policy 's/(group:users.*)"hosts": \["tv"\]/\1"host": ["tv"]/'
docker compose kill --signal HUP headscale 2>/dev/null
check "a misspelled rule refuses"         500 "$(eventually 500 user read.example.com)"
check "and only those it applies to"      200 "$(visit admin tv.example.com)"

echo "--- the container"
id=$(docker compose ps -q forwardauth)
health() { docker inspect --format '{{.State.Health.Status}}' "$id"; }
check "healthy while connected" healthy "$(health)"
docker compose exec -T server tailscale down
code=0
docker compose exec -T forwardauth /tailscale-forwardauth healthcheck 2>/dev/null || code=$?
check "health check fails while Tailscale is down" 1 "$code"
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
