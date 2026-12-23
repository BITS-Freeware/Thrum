#!/usr/bin/env bash
# Build the image, start it the way docs/self-hosting.md says, and check
# what that page promises about the container: who the server runs as, what
# it may do, where it is published, and that data outlives the container.
# Needs Docker with Compose, curl, and port 8080 free. It uses its own
# Compose project, and removes that project's containers and volumes at the
# end.
set -euo pipefail
cd "$(dirname "$0")/.."

export COMPOSE_PROJECT_NAME=thrum-container-test
base=http://127.0.0.1:8080
work=$(mktemp -d)
cleanup() {
  status=$?
  [ $status -eq 0 ] || docker compose --profile postgres logs --tail 50 || true
  docker compose --profile postgres down --volumes --timeout 5 || true
  rm -rf "$work"
  exit $status
}
trap cleanup EXIT

fail() {
  echo "FAILED: $*" >&2
  exit 1
}
# expect WHAT ACTUAL EXPECTED
expect() {
  [ "$2" = "$3" ] || fail "$1: got '$2', expected '$3'"
  echo "ok: $1"
}
inside() {
  docker compose exec -T thrum "$@"
}
# The data is for the server's user alone; not even the container's root,
# without the capability to override file modes, can look into it.
as_thrum() {
  docker compose exec -T --user thrum thrum "$@"
}
login() {
  curl -s -o /dev/null -w '%{http_code}' "$base/v1/sessions" \
    -H 'content-type: application/json' \
    -d '{"username":"alice","password":"container test password"}'
}
register() {
  curl -s -o /dev/null -w '%{http_code}' "$base/v1/accounts" \
    -H 'content-type: application/json' \
    -d '{"username":"alice","password":"container test password"}'
}

docker compose up --detach --build --wait

# The server is the container's first process, as the thrum user, with
# nothing left to gain privileges with.
expect "server process" "$(inside cat /proc/1/comm)" thrum-server
status=$(inside cat /proc/1/status)
field() {
  awk -v name="$1:" '$1 == name { $1 = ""; print substr($0, 2) }' <<< "$status"
}
expect "user ids" "$(field Uid)" "10001 10001 10001 10001"
expect "group ids" "$(field Gid)" "10001 10001 10001 10001"
for set in CapInh CapPrm CapEff CapAmb; do
  expect "$set" "$(field "$set")" 0000000000000000
done
expect "no_new_privs" "$(field NoNewPrivs)" 1
expect "setuid and setgid programs" "$(inside find / -xdev -type f -perm /6000)" ""

# What it may write.
if inside touch /written 2> /dev/null; then
  fail "the root filesystem is writable"
fi
echo "ok: read-only root filesystem"
expect "database mode" "$(as_thrum stat -c '%u %a' /data/thrum.sqlite)" "10001 600"

# Where it is published: loopback, and nowhere else on this machine.
expect "published address" "$(docker compose port thrum 8080)" 127.0.0.1:8080
for address in $(hostname -I); do
  case $address in
    *:*) url=http://[$address]:8080/healthz ;;
    *) url=http://$address:8080/healthz ;;
  esac
  if curl -s -o /dev/null --noproxy '*' --max-time 3 "$url"; then
    fail "the server answers on $url"
  fi
done
echo "ok: no answer on this machine's other addresses"

# It serves the web client, under its policy.
curl -sf --dump-header "$work/headers" -o "$work/index.html" "$base/"
grep -q '<script type="module"' "$work/index.html" || fail "no web client at /"
grep -qi '^content-security-policy: ' "$work/headers" || fail "no policy on the web client"
echo "ok: web client"

# Data outlives the container.
expect "register" "$(register)" 201
docker compose down --timeout 10
docker compose up --detach --wait
expect "log in to the account made before" "$(login)" 200

# A volume from before that root owns is handed over at the start.
docker compose stop --timeout 10
docker compose run --rm --no-deps -T --cap-add ALL --entrypoint chown thrum -R 0:0 /data
docker compose up --detach --wait
expect "volume owner" "$(as_thrum stat -c %u /data /data/thrum.sqlite | sort -u)" 10001
expect "log in after the handover" "$(login)" 200

# The PostgreSQL profile: the documented line in docker-compose.yml, on.
sed 's|# THRUM_DB: postgres|THRUM_DB: postgres|' docker-compose.yml > "$work/postgres.yml"
postgres() {
  docker compose --project-directory . --file "$work/postgres.yml" --profile postgres "$@"
}
postgres up --detach --wait
expect "account on the new database" "$(login)" 401
expect "register on PostgreSQL" "$(register)" 201
expect "log in on PostgreSQL" "$(login)" 200
if postgres logs thrum | grep 'thrum:thrum@'; then
  fail "the log holds the database password"
fi
echo "ok: the log does not hold the database password"
expect "published ports of PostgreSQL" "$(docker port "$(postgres ps -q postgres)")" ""
