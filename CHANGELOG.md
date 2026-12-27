# Changelog

All notable changes to Thrum are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[SemVer](https://semver.org/).

## [Unreleased]

This version cannot talk to 0.2.x clients or servers, and clients refuse
state saved by 0.2.x: start every client over with fresh state (see
"Upgrading" in the self-hosting guide).

### Security

- Post-quantum key agreement (decision 0023). Thrum's one MLS ciphersuite
  is now `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`, whose KEM,
  X-Wing, combines ML-KEM-768 with X25519, so traffic recorded today stays
  secret unless both are broken. Every key package and group the core, the
  CLI and the web client make uses it, and every leaf advertises only it.
  The server refuses a key package of any other suite with `400
  unsupported_ciphersuite`, clients refuse such packages and welcomes, and
  a migration drops the classical key packages a server stored before.
  The suite's code point is `0x0010`, which the IETF draft asks IANA for
  (issue #63). Signatures stay Ed25519.
- The CLI's TLS runs on rustls with the `aws-lc-rs` provider and offers
  the hybrid `X25519MLKEM768` key exchange first, falling back to X25519,
  P-256 and P-384. No crate in the build uses `ring` any more. The
  self-hosting guide asks for a proxy that offers `X25519MLKEM768` and
  shows how to check.

### Added

- Someone new asks before they share a conversation (decision 0026, #17).
  Creating a conversation with a person, or adding them, sends them a
  request if the two do not already share a conversation that one of them
  runs. They see who asks and how many members there are, and become a member
  by accepting; until then nothing of the conversation reaches them.
  Declining tells nobody. The CLI has `requests`, `accept`, and `decline`,
  and a running `recv` lets in whoever accepts. The web client lists requests
  above the chats, with buttons to accept, decline, or block, and shows who
  has not answered. New routes: `GET /v1/requests`,
  `POST /v1/requests/{conversation_id}/accept`, and `.../decline`.
  Conversations have a `pending` list, which only the admin sees filled. A new
  WebSocket frame, `{"type":"changed"}`, tells a client to look at its
  requests and sync, also when someone redeemed an invite.
  `THRUM_MAX_WAITING_REQUESTS_PER_ACCOUNT` caps unanswered requests.
- The admin can start a conversation's encryption group over when no device
  is left in it that could welcome the others back (decision 0027). Before, a
  conversation whose devices had all asked to rejoin could not be used again.
  The CLI has `restart`, and the web client a button on the group's page. The
  conversation, its members, and stored messages stay. Epochs count on in
  steps of 2^32 for each restart. Conversations have a `last_commit_by`, the
  sender of the last commit the server took.
- A passphrase can encrypt what a client saves: its session, keys, messages,
  and trust decisions (decision 0031). The CLI has `passphrase set`,
  `passphrase remove`, and `login --protect`, and asks for the passphrase or
  reads it with `--passphrase-file`. The web client has it on the Account
  page and asks when the page loads. Nobody can recover a lost passphrase;
  the device starts over.
- An admin can make another member the admin (decision 0030). The CLI has
  `make-admin`, and the web client a button beside each member on the group's
  page, which asks for a confirmation. The former admin stays a member. The
  conversation's invites and unanswered requests end, and requests the former
  admin has under way are refused. New route:
  `PUT /v1/conversations/{conversation_id}/admin`.
- The web client lets an admin remove a member on the group's page.
- The web client has an Account page, reached from Devices, where people
  download the data the server holds about them and delete their account
  (decision 0010). Until now only the CLI could do either.
- `GET /v1/blocks` lists the users the caller blocks, `thrum blocks` prints
  them, and the web client's Devices page has a button to unblock each.

### Changed

- An MLS payload whose envelope would pass the relay's message limit goes
  to the blob store, and the envelope names the blob with its size and
  SHA-256 (`{"kind":…,"blob":{"id","size","sha256"}}`). Hybrid Welcomes
  for groups at the default caps are several megabytes. A blob that does
  not match its digest is fetched again up to three times, then dropped,
  so it cannot hold up the queue behind it. Blob size and quota limits
  apply as for attachments.
- Saved client state records its ciphersuite. State from 0.2.x is refused:
  the CLI names the files to remove, and the web client offers to start
  over and clears its browser storage.
- Building takes Rust 1.100 and Node 26. The Compose file's PostgreSQL is 19,
  and keeps its data in another place in the volume (see "Upgrading" in the
  self-hosting guide). Every dependency is on its current version, among them
  OpenMLS 0.10, sqlx 0.9 with SQLite 3.54, argon2 0.6, reqwest 0.13, Vite 8,
  and TypeScript 7.
- `openmls`, `openmls_rust_crypto` and `openmls_basic_credential` are
  pinned to exact versions. Dependencies build optimized in debug and test
  builds, which keeps tests at the default caps fast.
- The account export (format version 2) also holds the caller's blocks,
  the invites they minted, their stored key packages and upload history,
  the hashes of what their devices sent in the last hour,
  the conversations they were removed from, their devices' signature keys,
  and when each message was queued and delivered. Everything but the
  messages comes from one database snapshot (decision 0010, #26).
- The server deletes a message as soon as its last recipient acknowledges
  it, and looks for expired messages once a minute instead of on every
  send and connection, which scanned the whole table while holding
  SQLite's write lock (#27).

### Fixed

- The web client keeps what is typed while the previous message is still being
  sent. Before, it was erased once that message had gone out. A message that
  could not be sent goes back into the field.
- A request that reaches the server twice is one message or one change to the
  group, also when another change was taken in between (decision 0029, #76).
  Before, the second copy was refused, so the client sent the message again
  and everyone read it twice. The server remembers what each device sent for
  an hour, by hash.
- When a device signs out or is revoked, or an account is deleted, the server
  tells one connected member of each conversation to sync, as it does for a
  newcomer. That member's device takes the keys out of the group at once.
  Before, they stayed until a member next happened to sync, and the web client
  went on listing the person until then. It now also reads the member list
  again whenever the group changes.
- The CLI no longer takes a connection that broke off, or went silent, for
  the end of its queue. It connects again, and fails if the rest still does
  not come. Before, it could go on with a send or a change to the group
  without having read a change that was still waiting.
- Logging out of the web client waits for a message that is being applied,
  so nothing is written back after the browser's storage is cleared, and
  drops unsent drafts.
- Requests that run while an account is being deleted no longer get a server
  error, and on PostgreSQL the deletion and those requests can no longer
  deadlock (decision 0028). Every transaction now locks conversations, then
  accounts, then devices. A caller whose own account is gone gets `401
  invalid_token`, and a send leaves out a device that is being deleted.
- A message is taken only in the group's current epoch (decision 0024). The
  clients send each message with `?epoch=N`, and the server answers `409
  stale_epoch` when a commit already took that epoch. The client then
  applies the commit and encrypts the message again. Before, a member who
  was removed and added again could send into the old group before the new
  welcome arrived: nobody could read the message, and the CLI reported it as
  sent. Now that send fails, says so, and asks for a new welcome.
- A commit and its welcome go in one request, and the server stores both or
  neither (decision 0025). The body is the commit followed by the welcome,
  and `?welcome=N` gives the length of the welcome. Before, the welcome was
  a request of its own. A message another member sent in between reached the
  new member first and was lost, and an add interrupted in between left the
  new member unable to read anything until the adding device's next change.
- The web client drops a message for a group it will never join, as the CLI
  does, where it used to be offered again on every connection until it
  expired. A message it cannot apply yet ends the connection, and the next
  one starts with the server's queue in order.
- Both clients download the blob of a message they have dealt with only
  once, however many messages name it. After `409 blob_exists` they check
  that the blob can be fetched before they send a message that names it.
- An upload over the body limit answers with the same error code as one
  the route itself finds too large (`message_too_large`, `too_large`, and
  `key_package_too_large`).
- Both clients check a downloaded attachment against the size its sender
  declared as well as its SHA-256, in one place in the core. The per-file
  key is wiped from memory after use and no longer prints in debug output.
- An admin whose device has no group for a conversation can remove a member
  from it. The CLI removed them on the server and then failed.
- A notice in the web client stays for its eight seconds. An incoming message
  used to take it off the screen.
- The self-hosting guide lists the security headers a proxy must send when
  it serves the web client's files itself.
- A sync no longer fails when more than 64 devices have asked to be welcomed
  again. It answers 64 and leaves the rest for the next sync.
- `serde_json` is updated to 1.0.157 for RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650. Thrum was not exposed: only the server enables the
  feature they concern, and it never parses untrusted input into the types
  they affect.
- On SQLite, a new account no longer gets the id of the newest account
  after it is deleted, and name lookups use an index, as on PostgreSQL. The
  migration rebuilds the `users` table (decision 0009, #27).

## [0.2.2] - 2026-12-03

This release fixes the issues described in the repository's
[security advisories](https://github.com/BITS-Freeware/Thrum/security/advisories)
for 0.2.1 and earlier. Upgrade the server and every web client.

### Security

- Removing a member is one transaction under the conversation's lock: the
  member row, their rejoin requests and the removal record change
  together. A removed user redeeming an invite during the removal, or
  after one that failed part way, no longer gets back in. Removing someone
  already removed answers `204` again, so a retry succeeds.
- Adds and invite redemptions check blocks under the conversation's lock,
  against the members read under it, so two people who block each other
  can no longer join one group through overlapping requests.
- The web client no longer merges its own membership commits before the
  server takes them. It stages each commit, sends it with
  `?commit_epoch=`, merges it once the server took it (or drops it when
  another commit took the epoch) and sends the welcome only after that
  (decision 0018). A commit whose send keeps failing stays pending and is
  sent again by the next sync. Before it encrypts, the web client reads
  the server's epoch and, when its group is behind, catches up on a fresh
  connection, so a message is not encrypted to an epoch a removal already
  ended. A device that refuses a commit or welcome, or whose group stays
  behind, asks to be welcomed again and drops the group, and its sync
  replaces the leaves of devices that asked (decisions 0020 and 0021).
  Waiting for the queue now fails instead of going ahead after five
  seconds. The wasm package exports the staged-commit functions in place
  of `add_members` and `remove_member`, and `process_welcome` takes the
  server's epoch and reports a refusal.
- The web client shows characters that change text direction (such as
  U+202E), and control characters, as visible escapes in every name,
  message, attachment name and identity it shows, as the CLI does, and
  saves attachments under a name with them replaced by `_`. The server
  refuses them in group names (`400 invalid_name`). The web client
  ignores an attachment whose blob id is not 32 hex characters, as the
  CLI does. `thrum_core::text::is_direction_control` holds the shared
  list.
- The server caps what a WebSocket client may send at 16 KiB per message
  and frame, so a socket can no longer make the server read 64 MiB before
  it authenticates. Sockets waiting to authenticate are limited to 32 per
  client address (an IPv6 /64) and 1024 in all; past either, the upgrade
  gets `503 too_many_connections`.
- Each live connection holds at most 256 outbound frames. A client that
  stops reading is disconnected when they fill, or when one frame takes
  more than 30 seconds to send, instead of the server keeping a copy of
  everything pushed to it. Its messages stay queued for its next
  connection.

### Added

- A device that refuses a commit or welcome it processed late asks to be
  welcomed again (#45, decision 0020). `POST /v1/conversations/{id}/rejoin`
  records the request. The conversation list shows open requests as
  `rejoin`, and the export lists the caller's own. The next member to run
  `sync` replaces the device's leaf with a fresh one in a single commit,
  sent with `?rejoined=`, which clears the request.
  `DeviceCrypto::stage_replace_members`, `forget_group`,
  `roster::plan_rejoins` and `MlsError::Refused` support it. `check_commit`
  accepts the removal of a listed device when the same commit adds it
  again.

- `POST /v1/conversations/{id}/messages?commit_epoch=N` marks the payload
  as a commit for epoch N (decision 0018). The server delivers a commit to
  the sending device too. `DeviceCrypto::stage_add_members`,
  `stage_remove_member`, `confirm_commit`, `discard_commit`,
  `pending_commit` and `unsent_welcome` let a client hold a commit until
  the server takes it.
- `DeviceCrypto::group_epoch` returns a group's current MLS epoch, so
  tests can check that members have applied the same commits.
- `thrum-server healthcheck` checks `/healthz` from inside the container;
  the image and the Compose file use it as their health check.
- The server prints its effective configuration at startup, with the S3
  secret shown only as set or unset.
- After authentication the WebSocket sends a `caught_up` frame once every
  queued message has been sent. Clients wait for it, and for the frames
  before it to be applied, before they change a group. Clients that do
  not know the frame ignore it.

### Changed

- The server refuses to start on a configuration value it cannot use (a
  number that does not parse, an unknown `THRUM_BLOB_BACKEND`, or a bad
  `THRUM_TRUSTED_PROXIES` entry) and names the variable, instead of
  falling back to a default. This covers `THRUM_PORT`, which used to fall
  back to 8080, and `THRUM_BIND`, which used to panic. `thrum-server
  healthcheck` reads both the same way and exits 2 on a bad value, so a
  mistyped port no longer looks healthy.
- The Compose file drops every capability the entrypoint does not need,
  sets `no-new-privileges`, keeps the root filesystem read-only and limits
  the number of processes. The server runs with no capabilities, and the
  image has no setuid programs.
- SQLite overwrites deleted rows in place (`secure_delete`).
- The server pings live connections every 30 seconds, so proxies with an
  idle timeout keep them open.
- In the container image, the default `0.0.0.0` bind prints a one-line
  note instead of the full warning, which now appears only when an
  operator chose a non-loopback address.

- `curve25519-dalek` 5.x moves to 5.1.0 for RUSTSEC-2026-0620 (AVX-512
  backend). The 4.1.3 copy has no fixed release and is recorded in
  `deny.toml`: its AVX-512 backend needs a nightly compiler, and Thrum
  builds on stable.
- `object_store` moves to 0.14 and `url` to 2.5.9, which clears the
  advisories on `quick-xml` (S3 responses) and `url`. `deny.toml` records
  why each remaining advisory does not reach Thrum, and CI runs
  `cargo deny check` (advisories, licenses, bans, sources).
- The image's base images are pinned by digest, and every cargo step in
  the image and in `scripts/build-wasm.sh` uses `--locked`, so a rebuild
  compiles the same code into the web client's JavaScript and wasm.
  Dependabot proposes digest updates, and CI records the SHA-256 of the
  wasm glue and the built web client for every commit and release tag.

### Fixed

- Login and `DELETE /v1/account` apply the registration password rules
  (8 to 1024 bytes, no NUL). A password outside them is `400
  invalid_password`; it used to be `401 invalid_credentials` after a full
  Argon2 check and counted toward the login lockout. The deletion body has
  the same 16 KiB cap as login, instead of the 2 MiB default.
- The server no longer hands out a key package twice when it was
  uploaded twice (#57, decision 0022). A repeated upload used to store a
  second copy, so two members could add the device with the same package
  and the device could open only one welcome. The server now lists the
  SHA-256 of every one-time package a device uploads. Uploading one again
  answers `200` with the stored copy's id, or
  `409 key_package_already_used` once it was handed out.
- A device that missed a commit while keeping its leaf no longer stays in
  an old epoch for good (#55, decision 0021). This can happen when a
  removal is cut short and the account is added again. `sync` now reads
  the server's epochs before it catches up. A group still behind after
  the catch-up asks to be welcomed again, as in decision 0020.
  `Client::conversation_epochs` lists the epochs.
- The server turns off Nagle's algorithm on every connection, so a live
  frame is no longer held back while the client's acknowledgement of the
  previous frame is delayed, which took tens of milliseconds on loopback.
- The export lists the messages the caller sent in a conversation they
  have since left, which the server keeps until the others have them
  (#52, decision 0016). It used to list only messages in conversations
  the caller still belonged to.
- A commit or message that arrives before a commit it follows is no longer
  dropped (#49, decision 0019). The device used to ignore it, apply the
  earlier commit, and stay an epoch behind for good. `process_incoming`
  now returns `Incoming::Early` for it. When it came live, the CLI leaves
  it queued and connects again, and catch-up sends the commits in order;
  one process tries the same message three times before it drops it. One
  that is still early in catch-up is dropped as before. The web client
  leaves it queued for the next connection. The server also pushes a message to live connections right after
  storing it, before its expiry sweep, so live frames keep the order the
  messages were stored in.
- Two devices that change a group in the same epoch no longer leave the
  second one on its own copy of the group (#46, decision 0018). The CLI
  sends a commit with the epoch it was built in, the server takes one
  commit per epoch and refuses the other with `409 stale_epoch`, and the
  CLI merges its own commit only once the server took it. A commit's
  welcome goes out after that. A commit whose reply was lost is handed
  back by the server and merged then, and a retry of it is answered with
  its id instead of being queued twice.
- A member who was removed and then added again joins the group again.
  With the server removal first, the removed device kept its old group
  and refused the new welcome. The conversation list now shows the epoch
  the server knows, and a device whose group is behind it takes the
  welcome.
- The CLI removes a member on the server before it sends the MLS removal
  commit (#45). Other devices accept a removal only once the server no
  longer lists the device, so a commit sent first was refused everywhere
  when the server removal then failed, for example a non-admin's attempt,
  and left the remover alone in a newer epoch. The web client already
  removed on the server first.
- Deleting a conversation owner's account hands ownership to the member
  who joined first, as decision 0010 says. Join times are whole seconds,
  so two members who joined in the same second used to tie, and the older
  account took over even if it joined later (#42).
- The CLI no longer acknowledges a Welcome, commit or message it could
  not apply because a request for the conversation's roster failed or its
  new MLS state could not be saved. The message stays queued, the
  command stops with the error, and the next run applies it. Before, the
  device lost the group or the message (#40).
- Administrative routes (adding or removing members, renaming, minting or
  revoking invites) answer someone outside the conversation with the 404
  of a conversation that does not exist, so a non-member cannot confirm
  that an id is real. A member who is not the admin still gets 403.
- Revoking an invite moves the token out of the URL into the request
  body (`POST /v1/conversations/{id}/invites/revoke`), so proxy access
  logs do not record it. The old `DELETE .../invites/{token}` is gone.
- A signed-out or revoked device's row no longer keeps the hash of its
  old token (migration 0011 clears existing ones).
- `thrum-server healthcheck` dials the address in `THRUM_BIND` (loopback
  for a wildcard bind), so a server bound to one specific address is no
  longer reported unhealthy. The Compose file gives the read-only
  container a small `/tmp` for SQLite's temporary files.
- The dummy password hash for unknown names is computed off the async
  workers, like every other Argon2 run.
- The threat model and the self-hosting guide say that the web client
  protects against the operator only while the operator serves an honest
  build, that whether an account exists is public, that session tokens
  do not expire, and that a last-resort key package is reused. PROMISES.md
  lists these as limitations and names the tests added since 0.2.0.

- Account deletion is all or nothing. It signs the account's devices out
  first and runs every database step in one transaction, so another
  device writing at the same moment can no longer leave a half-deleted
  account that still works. Blob objects are deleted after the commit,
  and ones the store fails to delete are retried by the sweeper
  (decision 0010, migration 0010).
- The sweeper keeps an expired blob's row until the store has deleted its
  object, so a failed delete is retried instead of orphaning the object.
- An upload claims its blob id before storing the object, and the disk
  store writes each object under a temporary name and renames it into
  place. Two overlapping uploads of one id no longer leave a row whose
  object the losing upload deleted, and a fetch never reads a partly
  written object.
- The server no longer prints the database password. The URL it logs has
  the password replaced, and a PostgreSQL server that does not answer yet
  is retried for `THRUM_DB_CONNECT_WAIT_SECONDS` (default 30) before
  startup ends with an error instead of a panic. With the Compose
  `postgres` profile the server waits for PostgreSQL's health check.
- Blob ids no longer appear in server logs; log lines name a blob by a
  short hash of its id.
- A device that was offline while members were added or removed applies
  those changes before it plans its own roster change or sends. Before,
  its next sync could commit a stale change and split the group into
  members who could no longer read each other. The command-line client's
  `recv` also shows what was queued before it syncs.
- A device whose state was restored from a copy taken before its last
  key-package top-up can be invited again. Before each top-up it withdraws
  the packages the server holds that it can no longer open, through the
  new `GET /v1/key-packages` and `DELETE /v1/key-packages/{id}`, so the
  next inviter gets one it can read instead of a Welcome it drops.
- The server stops cleanly on SIGTERM or Ctrl-C: it finishes open
  requests, closes the database and writes the SQLite write-ahead log back
  into the database file, so a copy of `thrum.sqlite` after a stop holds
  everything.
- An unknown path under `/v1/` answers with a JSON 404.
- A PostgreSQL URL with an upper-case scheme is recognised.
- The self-hosting guide gives a full nginx TLS example with the attachment
  body size and WebSocket timeout it needs, the right WebSocket path
  (`/v1/ws`), a safe backup procedure for SQLite, a loopback-only
  `docker run` example, and the PostgreSQL quick start in the right order.

## [0.2.1] - 2026-11-22

This release fixes the issues described in the repository's
[security advisories](https://github.com/BITS-Freeware/Thrum/security/advisories)
for 0.2.0 and earlier. Upgrade the server and every client.

### Security

- Clients check every commit and welcome against the server's member list
  and refuse changes it does not back: adding a leaf that is not a listed
  device of a member, removing a member the server still lists, or joining a
  group from a welcome meant for another conversation. A refused change
  leaves the device as it was (decision 0014).
- The server binds a signature key to each device from its first key
  package and refuses packages with another key or another device's
  identity. Clients compare leaves with these keys.
- The sender shown for a message is the MLS credential that signed it. A
  frame whose relay label disagrees is dropped, and a message from a removed
  device is ignored.
- A failed welcome no longer uses up the one-time key package it named.
- One device runs in one place at a time. A CLI command waits while another
  command uses the same device, and the web client runs in one tab and shows
  a notice in the others (decision 0015).
- The server keeps one live socket per device: a new connection closes the
  older one, a closing connection no longer unregisters a newer one, and
  revoking a device, logging out or deleting the account closes its socket.
- The CLI replaces its state files atomically, readable by the owner only,
  and refuses to start from a damaged message store instead of silently
  forgetting trust decisions.
- Clients pin each device's signature key on first sight. A known device with
  another key waits for the user, trust on first use is per account rather
  than per conversation, and a device listed again after its removal waits
  for the user.
- A deleted account's name cannot be registered again.
- The web client applies frames it has received before sending.
- Login limits keep only canonical names (every invalid name shares one
  key), forget old failures, and cap login and registration bodies at
  16 KiB, so failed logins no longer grow server memory without bound.
- The login lockout and per-account limit are kept per client address, so a
  stranger's guesses no longer lock the owner out. A new hourly ceiling
  (`THRUM_LOGIN_FAILURES_PER_ACCOUNT_PER_HOUR`, default 100) bounds guesses
  spread across addresses. IPv6 clients are limited per /64.
- Wrong passwords on account deletion count toward the login limits, and
  password hashing runs off the async workers.
- A block between any two people in a conversation refuses creating it,
  adding to it and redeeming its invites, not only blocks involving the
  caller (decision 0016).
- A member the admin removed cannot rejoin through an invite until the admin
  adds them again.
- An account export holds only messages the account sent or was sent.
- Deleting an account keeps messages it sent that other members have not
  received yet, so members who were offline still get the commits they
  need; clients accept such a commit from an account that has since left.
- The nginx example overwrites `X-Forwarded-For`, and the self-hosting guide
  and Compose file say which `THRUM_TRUSTED_PROXIES` value a proxied install
  needs.
- The member cap holds for invites too, and for adds and redemptions that
  overlap. Redeeming an invite again no longer spends a use (decision 0017).
- Sends are limited per device (`THRUM_MESSAGES_PER_DEVICE_PER_MINUTE`,
  default 120), and what an account has sent that is still queued is capped
  (`THRUM_QUEUED_BYTES_PER_ACCOUNT`, default 100 MiB).
- Catch-up on connect and the account export load messages a page at a
  time instead of all at once.
- Signed-in devices per account are capped
  (`THRUM_MAX_DEVICES_PER_ACCOUNT`, default 20), and device labels are at
  most 64 bytes.
- Parallel uploads can no longer pass the daily upload quota together.
- Key-package uploads and fetches of one device run one after another: the
  stock cap holds, a device keeps one last-resort package (the newest), and
  concurrent fetches on PostgreSQL take one-time packages while any remain.
  `THRUM_KEY_PACKAGE_MAX_PER_DEVICE=0` now means unlimited, as documented.
- Key-package fetches are also limited per caller and device
  (`THRUM_KEY_PACKAGE_FETCH_PER_CALLER_DEVICE_PER_MINUTE`, default 10).
  Past a device's overall ceiling, fetches get its last-resort package, so
  one user can no longer stop others from adding a device or drain its
  stock.
- The web client acknowledges messages it can never read (no envelope, bad
  base64, bytes that are not MLS for a group it is in), so they are not
  replayed on every reconnect for a week.
- The CLI escapes control characters and text-direction overrides in
  everything it prints, so message text, attachment names and server
  answers cannot move the cursor, rewrite earlier lines, set the window
  title or write the clipboard.
- The CLI no longer crashes on a reply whose quoted id has a multi-byte
  character where it is shortened.
- The CLI ignores an attachment whose blob id is not 32 hex characters, and
  builds every request path from encoded segments, so an id from a peer or
  the server cannot reach another route.
- The CLI writes its session file (with the device token), saved
  attachments, `fetch --out` files and exports readable by the owner only,
  like its keys and message store. `delete-account` also removes the keys,
  the history and the attachments directory.
- The server creates its SQLite database and its blob files readable by its
  own user only, and the container entrypoint sets `umask 077` and
  tightens an existing `/data` volume.

## [0.2.0] - 2026-11-14

### Security

- Key-package fetch requires a session, is rate-limited per caller and per
  target device, and stops at a per-device cap. One last-resort package is
  kept and is not deleted, so a group can still be formed after the one-time
  stock is empty (decision 0013).
- A device that appears after its account was added is not joined to existing
  conversations until the user trusts it. Both clients show that device and
  can accept it. Devices present at the moment the user adds the account are
  still trusted then.
- Revoking a device removes its MLS leaf on the next sync by a remaining
  member, so a message sent after that removal is unreadable to the revoked
  device. The threat model states that test.
- Rate limits use `X-Forwarded-For` or `Forwarded` only when the immediate
  peer is in `THRUM_TRUSTED_PROXIES`. Login has a separate per-account limit
  and an exponential backoff after repeated failures.
- Responses send a Content-Security-Policy (including
  `script-src 'self' 'wasm-unsafe-eval'`), `nosniff`, `no-referrer`, and
  `frame-ancestors 'none'` / `X-Frame-Options: DENY`.
- The default listen address is `127.0.0.1`. Binding any other address prints
  a warning that passwords and tokens are in the clear without TLS. Compose
  publishes `127.0.0.1:8080:8080`. The container image still sets
  `THRUM_BIND=0.0.0.0` so a proxy on the host can reach it, and it runs as
  user `thrum` (uid 10001) after the entrypoint gives that user `/data`.

### Added

- Invite expiry and a maximum number of uses. A request that omits them gets
  7 days and one use. `0` means no expiry or unlimited uses.
- A member cap, `THRUM_MAX_GROUP_MEMBERS` (default 50, `0` unlimited).
- `GET /v1/meta` and a source link in the web client, for the AGPL offer of
  source. `THRUM_SOURCE_URL` overrides the default repository URL.
- `rust-toolchain.toml` pins Rust 1.91.0, which is the minimum the workspace
  declares.

### Changed

- **Renamed to Thrum.** Crates are `thrum-core`, `thrum-server`, `thrum-cli`
  and `thrum-wasm`. Release 0.1.0 used a different environment-variable prefix;
  server settings use `THRUM_*`. Exports report `"format": "thrum-export"`.
  The repository is [BITS-Freeware/Thrum](https://github.com/BITS-Freeware/Thrum).
  See decision 0012.
- The web client's wasm package is built from source in CI and in the Docker
  image with wasm-bindgen-cli 0.2.130. Generated wasm files are no longer
  committed.
- Workspace and web client versions are 0.2.0.

## [0.1.0] - 2026-11-13

First release: a small, end-to-end-encrypted messenger with a self-hostable
server, a CLI client and a web client.

### Added

- **Accounts and devices.** Registration, login, multiple devices per user
  with per-device session tokens, device listing and revocation, and MLS key
  packages uploaded and served per device. Passwords are stored as Argon2id
  hashes with per-user salts.
- **Message relay.** Conversations, delivery of MLS ciphertext over
  WebSocket, an offline queue that replays undelivered messages, and
  delivery acknowledgements. The server never holds group keys and relays
  only opaque payloads.
- **End-to-end encryption (MLS).** Every conversation is an MLS group
  (via OpenMLS, DHKEMX25519/Ed25519 ciphersuite). Members join through
  welcomes, removed members cannot read later messages, newly added members
  cannot read earlier ones, and every application message is authenticated
  to its sender's leaf.
- **Conversation features.** Group names, an admin role, invite links,
  blocking, replies, edits, deletions and read receipts — all carried
  inside the encrypted payload.
- **Attachments.** Encrypted before upload with a per-file key bound to the
  blob id; the server stores only ciphertext, with per-user upload quotas,
  retention expiry, a disk or S3-compatible backend, and integrity checks
  on download. Large images are recompressed client-side before sending.
- **Web client.** A TypeScript client served by the server itself: login,
  conversation list, chat, group management, devices, and attachments, with
  live updates over WebSocket.
- **CLI client.** A terminal client with the same feature set, including
  an end-to-end test mode used by the integration tests.
- **Deployment.** SQLite (default) and PostgreSQL support, configuration
  through environment variables, a Dockerfile, a Docker Compose file, and
  a self-hosting guide covering storage, TLS termination and updates.
- **Data export and account deletion.** A user can export their own data
  and delete their account and devices.
- **Hardening.** Fuzz tests for every parser that reads network data (plus
  libFuzzer targets under `fuzz/`), rate limiting of registration and
  login, and per-device key-package validation in the clients.

### Security

- The threat model (`docs/threat-model.md`) maps every adversary capability
  to a test, a mitigation, or a documented limitation, and was re-checked
  against the shipped code for this release.
- Fuzzing found and fixed a reachable crash: malformed MLS input could
  panic inside the `tls_codec` dependency; all OpenMLS parse entry points
  now guard against it and return typed errors (decision 0011).

### Known limitations

Documented in the threat model's "Out of scope in 0.1.0": no metadata
protection from the server operator, no at-rest encryption of client state,
TLS termination is an operational requirement rather than code-enforced,
and other items listed there.

[Unreleased]: https://github.com/BITS-Freeware/Thrum/compare/v0.2.2...HEAD
[0.2.2]: https://github.com/BITS-Freeware/Thrum/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/BITS-Freeware/Thrum/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/BITS-Freeware/Thrum/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/BITS-Freeware/Thrum/releases/tag/v0.1.0
