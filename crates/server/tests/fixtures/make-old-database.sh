#!/usr/bin/env bash
# Make a database as an older release left it, for tests/upgrade.rs: run that
# release's own server and CLI through the same steps, then dump the tables.
#
#   git worktree add /tmp/old v0.1.0
#   (cd /tmp/old && cargo build -p thrum-server -p thrum-cli)
#   ./make-old-database.sh /tmp/old/target/debug sqlite > 0.1.0.sqlite.sql
#   ./make-old-database.sh /tmp/old/target/debug \
#     postgres://thrum@localhost:5432/a_new_empty_database > 0.1.0.pg.sql
#
# Needs python3, and pg_dump for PostgreSQL. The accounts, passwords, tokens,
# and keys in the dumps were made up by this script and are used nowhere.
set -euo pipefail

bin=$(cd "$1" && pwd)
target=$2
work=$(mktemp -d)
trap 'kill "$server" 2>/dev/null || true; rm -rf "$work"' EXIT
cd "$work"

db=$target
[ "$target" = sqlite ] && db=$work/old.sqlite
export THRUM_PORT=18099
THRUM_DB=$db THRUM_BLOB_DIR=$work/blobs "$bin/thrum-server" > server.log 2>&1 &
server=$!
base=http://127.0.0.1:$THRUM_PORT
for _ in $(seq 100); do
  curl -sf "$base/healthz" > /dev/null && break
  sleep 0.1
done

as() {
  local who=$1
  shift
  "$bin/thrum" --server "$base" --state-file "$work/$who.json" "$@" >&2
}
# The id of the newest conversation of a user, by group name.
conversation() {
  local token
  token=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["token"])' "$1.json")
  curl -sf -H "authorization: Bearer $token" "$base/v1/conversations" |
    python3 -c 'import json,sys; print([c["id"] for c in json.load(sys.stdin) if c["name"]==sys.argv[1]][0])' "$2"
}

for who in alice bob carol dave; do
  as "$who" register --username "$who" --password "old password of $who"
  as "$who" login --username "$who" --password "old password of $who"
done
as alice create --members bob,carol --name "old friends"
friends=$(conversation alice "old friends")
as bob recv --once --timeout 5
as alice send --conversation "$friends" --text "queued for bob and carol"
echo "an old file" > file.txt
as alice attach --conversation "$friends" --file file.txt
as bob create --members alice,dave --name "bobs group"
bobs=$(conversation bob "bobs group")
invite=$("$bin/thrum" --server "$base" --state-file bob.json invite --conversation "$bobs")
as bob remove --conversation "$bobs" --member alice
as carol block --user bob
as dave delete-account --yes --password "old password of dave"

kill "$server"
wait "$server" 2>/dev/null || true

# What the test needs and the database holds only as hashes.
echo "-- invite ${invite##* }"
for who in alice bob carol; do
  python3 -c '
import json, sys
print("-- session %s %s" % (sys.argv[1], json.load(open(sys.argv[1] + ".json"))["token"]))' "$who"
done
if [ "$target" = sqlite ]; then
  python3 -c '
import sqlite3, sys
print("PRAGMA foreign_keys=OFF;")
for line in sqlite3.connect(sys.argv[1]).iterdump():
    print(line)' "$db"
else
  # Lines with a backslash are commands to psql, not SQL.
  pg_dump --inserts --no-owner --no-privileges "$db" | grep -v '^\\'
fi
