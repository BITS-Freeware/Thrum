# 0010: Data export and account deletion

Date: 2026-11-12
Status: accepted
Milestone: M7 (hardening and 0.1.0)

The roadmap asks for an export of a user's own data and account deletion.
This decides what both mean for a server that holds only ciphertext.

## Export

`GET /v1/account/export` answers one JSON document holding everything the
server knows about the calling user:

- `account`: id, username and creation time;
- `devices`: id, label, creation and revocation times, and the registered
  signature key;
- `key_packages`: the stored key packages by id, device, upload time and
  whether each is the last-resort one, and `key_package_uploads`: the
  SHA-256 and time of every one-time package uploaded (decision 0022);
- `recent_sends`: what the user's devices sent in the last hour, by hash,
  with the message's id and the time (decision 0029);
- `conversations`: id, name, creation time, when the user joined, the
  member list, the owner, and the user's open requests to be welcomed again
  (decision 0020), for every conversation the user belongs to;
- `removals`: conversations an admin removed the user from, and when;
- `invites`: the invites the user minted: id, conversation, creation,
  expiry and revocation times, and the use limit and count;
- `blocks`: whom the user blocked, and when;
- `messages`: the messages the user's devices sent, including in a
  conversation the user has since left, and the ones queued for the user's
  devices: id, conversation, sender name, time, the payload the server
  stored (decision 0016; this used to be every stored message), and when it
  was queued for and delivered to each of the user's devices;
- `blobs`: the user's uploaded attachments as id, size, and timestamps.

It leaves out secrets the user already has or never sees (the hashes of
the password, session tokens and invite tokens), the bytes of key packages,
the server's own bookkeeping (commit epochs and insertion order), and what
belongs to other people: a user is not told who blocked them.

Format version 2 (2026-12-23) added key packages, uploads, removals, requests,
invites, blocks, signature keys and delivery times. A test lists every
column of the schema with its place in the export or the reason it is left
out, and fails when a migration adds one it does not list.

Everything but the messages is read in one transaction that sees a single
state of the database, so the parts agree with each other. Holding that
transaction open while a slow client downloads would tie up a database
connection, so the messages follow it page by page: those stored when the
export began, less any delivered or expired in the meantime.

Message payloads are exported exactly as stored: ciphertext. The server
cannot decrypt them (decision 0006), and the export must not become a
side channel around that. A client that keeps its keys can decrypt its
copy; the export itself is proof of what the server sees. The document is
plain JSON, `Content-Disposition: attachment`, in one response. The server
reads the messages a page at a time and streams them (decision 0017), so a
long history is never held in memory at once.

## Deletion

`DELETE /v1/account` takes the account password in the body. A live
session token alone is not enough: deleting an account is the one action
a stolen token must not be able to do quietly. Wrong password answers
`401 invalid_credentials` and deletes nothing.

Deletion first signs out every device of the account and closes their
sockets, so no new request of the account starts. The database steps
then run in one transaction, so a failure leaves the account as it
was; requests of the account already in flight finish before it or find the
account gone (decision 0028 says what PostgreSQL locks, and in what order). Inside the transaction it removes, in
foreign-key-safe order:

1. the user's `blobs` rows, recording each id in `blob_tombstones`.
   After the commit the server deletes the objects from the blob store
   and drops each tombstone once the store confirms the object is gone
   (a missing object counts). A tombstone keeps its id from being
   claimed by a new upload, and the sweeper retries objects the store
   failed to delete, so the ciphertext bytes really leave the disk;
2. invites the user minted (`invites.created_by` has no cascade);
3. messages the user's devices sent (`messages.sender_device` has no
   cascade); their delivery rows go with them. Since decision 0016,
   messages another member has not received yet are kept for them;
4. the user's devices — cascading their key packages and queued
   deliveries, and killing every session at once;
5. ownership of conversations the user owned passes to the member who
   joined earliest, or to nobody when no member remains;
6. the user row itself — cascading memberships and blocks;
7. conversations left with no members at all — cascading their messages
   and invites.

Recipients keep the copies they already hold on their own devices; as
with message deletion (decision 0007), the server cannot reach into
other people's machines, and the threat model says so.

## Foreign keys on SQLite

The explicit order above assumes cascades fire, but `PRAGMA
foreign_keys` defaults to off per SQLite connection, so until now
cascades never fired on SQLite and nothing enforced the schema's
`REFERENCES` clauses there. `db.rs` now turns `foreign_keys` on for
every SQLite connection it opens, matching PostgreSQL's always-on
enforcement. Deletion works identically on both backends; existing
write paths only ever inserted rows that satisfy the constraints.

## Client surface

The CLI grows `export` (writes the JSON document to a file, default
`thrum-export.json`) and `delete-account --password ... --yes` (the
`--yes` flag is a second, local confirmation; on success the CLI removes
everything the device kept: the session, the keys, the message history, and
saved attachments). The API is what other clients build on.

Since 2026-12-26 the web client has both on its Account page. The export is
the server's document, saved as `thrum-export.json`. Deletion asks for the
password, and on success clears the browser's keys, history, and session.
A wrong password changes nothing.

Since then, the server also tells one connected member of each conversation
the account was in to sync, so that its devices leave the encrypted groups
at once (decision 0013).

## Limitations

- Export is a single JSON document; no streaming or partial export.
- Deleting the last admin's account hands ownership to the earliest
  remaining member; a group the deleted user owned alone disappears.
- The export contains member usernames of shared conversations — that
  is data the server already shows to members through the API.
