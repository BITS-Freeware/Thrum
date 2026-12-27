# Promises

Every claim Thrum makes about its behavior, in one numbered list. Each
promise names where it is made, how it is checked today, and what kind of
fault could break it. The point is that no document claims more than the
tests show. When a promise has no test yet, it says so.

This list was taken at `v0.2.0` (`18c997d`). Line numbers refer to that
commit. "Checked by" entries are kept current as tests are added.

## How to read an entry

- **Source**: the file and line that make the claim.
- **Checked by**: the test that holds the claim today, by crate and name.
  "Gap" means no test checks it yet; "Partial" means a test checks part of
  it, and the entry says which part is missing.
- **Could break under**: the faults a test campaign should inject against
  this promise.

Promises are grouped by subject. A promise keeps its number for good; if it
is withdrawn, the entry stays with the reason.

## Confidentiality of content

### P1. The server never holds message plaintext

- **Source**: README.md:9; docs/self-hosting.md:3-4 and 200-203;
  docs/threat-model.md:23-25; decision 0002; decision 0006 (Consequences).
- **Checked by**: `thrum-cli` e2e tests
  `two_cli_clients_exchange_encrypted_messages`,
  `added_member_cannot_read_earlier_messages`,
  `group_names_and_invite_links_flow` and
  `edits_deletes_and_read_receipts_flow`, on both databases, search for the
  plaintext they sent in every request the server was sent and in every
  value of its database, with the base64 inside each envelope decoded
  (`Server::assert_never_had` in `crates/cli/tests/support`).
  `the_scan_finds_text_a_client_failed_to_encrypt` checks that the search
  sees text sent without encryption, and `thrum-server`
  `secrets::the_log_holds_nothing_clients_sent` covers the log. Blobs are
  covered by P3. The search has been wrong twice. At `v0.2.0` this search read only
  the main database file. The server runs SQLite in WAL mode, and while the
  test runs that file holds only its 4 KiB header page; every row is in the
  `-wal` file. A probe in `two_cli_clients_exchange_encrypted_messages`
  confirmed that the main file contained neither the username `alice` nor
  the conversation id, so the search would have passed whatever the server
  stored. After that it read the log too, but a message is deleted once
  every device has it, and its MLS bytes are base64 in the envelope, so a
  client that sent text in the clear could still have passed.
- **Could break under**: a client bug that sends an application message
  outside MLS; a new payload kind added to the envelope without
  encryption; debug logging of request bodies; a crash or restart between
  the encrypt and send steps.

### P2. Edits, deletions, replies and read receipts are inside MLS

- **Source**: decision 0007 choice 4; docs/self-hosting.md:202-203.
- **Checked by**: `thrum-cli` e2e `edits_deletes_and_read_receipts_flow`
  searches for the edited and reply text, and for the field names that
  mark an edit, a delete, a reply or a read receipt (the same scan as P1).
- **Could break under**: the same faults as P1.

### P3. The server never holds attachment plaintext

- **Source**: decision 0008 choices 1-2 and Consequences;
  docs/self-hosting.md:4 and 187.
- **Checked by**: `thrum-cli` e2e `attachments_flow_end_to_end` searches
  the server database and every stored blob for the original file bytes.
  `thrum-core` `attachment::tests::roundtrip`, `keys_are_fresh`.
- **Could break under**: an upload path that skips `encrypt_file`; reuse of
  a key and nonce across files; image recompression applied after
  encryption instead of before.

### P4. An attachment opens only when it is intact and has the blob id it was sent with

- **Source**: decision 0008 choice 1 (blob id bound as AAD); decision 0011
  ("received attachments are saved verbatim after the sha-256 check").
- **Checked by**: `thrum-core` `attachment::tests::wrong_key_fails`,
  `wrong_blob_id_fails`, `tampered_bytes_fail`,
  `truncated_ciphertext_fails`, and
  `a_file_opens_only_as_its_sender_declared_it` (the size and SHA-256 check
  that both clients use); the web
  e2e test "an attachment that is not what its sender declared is not
  saved".
- **Could break under**: a server that serves different bytes for an id;
  a sender that lies about the SHA-256 or size; truncated downloads.

## Group membership and MLS

### P5. A removed member cannot read messages sent after removal

- **Source**: docs/threat-model.md:98-100; decision 0006 choice 6.
- **Checked by**: `thrum-core` `mls::tests::removed_member_cannot_read_later_messages`;
  `thrum-cli` e2e `removed_member_stops_receiving_messages`; `thrum-cli`
  membership `a_removal_reaches_the_other_members`,
  `a_removal_the_server_refuses_sends_no_commit`.
- **Could break under**: the removing commit lost, delayed or reordered;
  two members committing at once; the server withholding the commit from
  some members; the removed member's client restoring old state.

### P6. A new member cannot read messages sent before they were added

- **Source**: docs/threat-model.md:104-105; decision 0006 (Consequences).
- **Checked by**: `thrum-core` `mls::tests::added_member_cannot_read_earlier_messages`;
  `thrum-cli` e2e `added_member_cannot_read_earlier_messages`.
- **Could break under**: a server that replays old ciphertext to the new
  member; a welcome processed out of order.

### P7. No member can forge a message from another member

- **Source**: docs/threat-model.md:101-103 ("exercised by M3 tests").
- **Checked by**: `thrum-cli` `membership::a_relabeled_message_is_dropped`
  has the relay label one member's ciphertext as another's and checks that
  the receiver drops it and keeps the original message; `thrum-core`
  `mls::tests::a_message_written_from_another_members_leaf_is_ignored` has a
  member encrypt a message from another member's leaf, which every member
  has the keys for, and checks that the signature alone stops it.
- **Could break under**: a client that shows a sender name taken from the
  decrypted payload instead of the MLS sender leaf; edit or delete
  applied by matching a username in the payload.

### P8. Edits and deletes apply only to the sender's own messages

- **Source**: decision 0007 choice 4.
- **Checked by**: `thrum-cli` `store::tests::edits_and_deletes_only_by_the_sender`;
  `read_receipts_ignore_the_reader_and_deduplicate`; the web e2e test "a
  member cannot edit or delete another member's message".
- **Could break under**: the sender identity taken from the payload rather
  than MLS (see P7); username case differences.

### P9. A malformed MLS message, welcome or key package cannot crash a device or damage its group state

- **Source**: docs/threat-model.md:63-68 and 106-110; decision 0011.
- **Checked by**: `thrum-core` fuzz tests
  `fuzz_mls_process_incoming_never_panics_and_state_survives` and
  `fuzz_mls_welcome_and_key_package_never_panic`, which CI also runs as
  WebAssembly, where a panic cannot be caught (`scripts/test-wasm.sh`); the
  libFuzzer target `mls_process`.
- **Could break under**: a panic in a step after parsing (decision 0011
  leaves those loud by design); a new OpenMLS version that moves where it
  asserts; a well-formed but semantically hostile commit.

### P10. Every device is its own MLS member, and a group id is its conversation id

- **Source**: decision 0006 choices 1-2.
- **Checked by**: `thrum-core` `mls::tests::identity_split`,
  `a_device_and_a_group_give_the_names_they_were_made_with`,
  `roundtrip_between_two_members`; `thrum-cli` e2e
  `a_second_device_joins_existing_conversations`; `thrum-cli`
  `rejoin::a_device_that_refuses_a_late_welcome_is_welcomed_again` and
  `a_device_that_refuses_a_late_commit_is_welcomed_again` (a device that
  refused a change it saw late is brought back, decision 0020), and
  `a_device_left_behind_by_a_missed_commit_is_welcomed_again` (a device
  that missed a commit is brought back, decision 0021).
- **Could break under**: a username containing `#`; case differences
  between the username in the credential and the one the server lists.

## Devices and key packages

### P11. A device that appears after an account was first seen joins only after its owner trusts it

- **Source**: docs/threat-model.md:40-47; decision 0013 choice 1;
  CHANGELOG.md (0.2.0, Security).
- **Checked by**: `thrum-core` `roster::tests::later_devices_wait_and_revoked_devices_are_removed`,
  `a_trusted_device_is_added_on_a_later_sync`,
  `a_replacement_device_stays_pending_after_the_leaf_is_gone`;
  `thrum-cli` `device_security::tests::a_new_device_is_not_added_until_it_is_trusted`.
  The web e2e test "a new device of an account waits for approval, and then
  shares its messages" covers the web client.
- **Could break under**: a server that lists a device at the account's
  first sight (documented limitation); a client that loses its record of
  which accounts it has seen; two members syncing at once.

### P12. Devices present at an account's first sight are trusted then

- **Source**: docs/threat-model.md:40-44; decision 0013 choice 1.
- **Checked by**: `thrum-core` `roster::tests::the_first_sight_of_an_account_admits_its_current_devices`,
  `an_explicit_add_admits_current_devices_only`.
- **Could break under**: this is the documented limitation side of P11: a
  malicious server can substitute a device at first sight. A campaign
  should confirm that this is the only window.

### P13. A revoked device cannot read messages sent after its leaf is removed

- **Source**: docs/threat-model.md:83-88; decision 0013 (Consequences);
  CHANGELOG.md (0.2.0, Security).
- **Checked by**: `thrum-cli` `device_security::tests::a_revoked_device_cannot_read_messages_sent_afterwards`;
  `thrum-core` `roster::tests::later_devices_wait_and_revoked_devices_are_removed`;
  `thrum-server`
  `requests::a_member_who_is_connected_hears_that_a_device_or_an_account_is_gone`.
- **Could break under**: no remaining member connected (the window between
  revocation and removal is then open until someone syncs); two
  members removing at once; a failed removal that is never retried.

### P14. A client adds a fetched key package only when its credential is the device that was asked for

- **Source**: docs/threat-model.md:31-35 ("enforced in the add flow of both
  clients").
- **Checked by**: `thrum-cli` `chat::tests::a_mismatched_key_package_is_rejected`;
  the web e2e test "a key package of another device than the one asked for
  is not added".
- **Could break under**: a server that serves another device's package; an
  identity that differs only in letter case.

### P15. Key-package fetch needs a session, is rate-limited, is capped, and keeps one last-resort package

- **Source**: docs/threat-model.md:36-39; decision 0013 choice 2;
  docs/self-hosting.md:108-110.
- **Checked by**: `thrum-server` `keypackages` tests
  `anonymous_key_package_fetch_is_rejected`,
  `key_packages_need_auth_and_respect_limits`,
  `key_package_stock_is_capped_and_last_resort_survives_drain`,
  `key_package_fetch_is_rate_limited_per_caller_and_device`,
  `revoked_device_key_packages_are_unfetchable`,
  `a_key_package_uploaded_twice_is_handed_out_once` (a one-time package
  goes out once, however often it was uploaded; decision 0022);
  `thrum-core` `mls::tests::last_resort_key_package_joins_a_second_group`.
- **Could break under**: concurrent fetches racing the last one-time
  package; uploads racing the cap; PostgreSQL ordering differences; a
  repeated upload of a package stored before decision 0022.

## Accounts and sessions

### P16. Passwords are stored only as Argon2id hashes with per-user salts

- **Source**: docs/threat-model.md:48-52; CHANGELOG.md (0.1.0).
- **Checked by**: `thrum-server` `accounts::tests::password_hashes_are_argon2id`.
- **Could break under**: a code path that logs the login body.

### P17. A login for an unknown name costs the same time as a wrong password

- **Source**: docs/threat-model.md:51-52 ("unknown-name logins burn time on
  a dummy hash").
- **Checked by**: `accounts::tests::dummy_hash_is_a_real_argon2id_string`
  checks that the dummy hash is valid;
  `secrets::an_unknown_name_takes_as_long_as_a_wrong_password` measures both,
  and `a_failed_login_does_not_tell_whether_the_account_exists` compares the
  answers through the per-account limit and backoff.
- **Could break under**: early returns before hashing; different error
  bodies or status codes for the two cases; the per-account backoff
  applied only to existing accounts.

### P18. Session tokens are stored hashed, and revoking a device kills its token at once

- **Source**: docs/threat-model.md:89-90; decision 0007 choice 2;
  `crates/server/src/auth.rs:46`.
- **Checked by**: `thrum-server` `devices::devices_list_and_revoke`,
  `accounts::register_login_logout_roundtrip`,
  `ws::ending_a_device_closes_its_socket` (revocation, logout and account
  deletion close the open socket), and
  `accounts::ended_sessions_keep_no_token_hash` (the hash of an ended
  session's token is dropped).
- **Could break under**: a WebSocket opened before revocation that stays
  open; a revocation racing a login.

### P19. Login and registration limits follow the real client address only behind a trusted proxy, and login also has a per-account limit with backoff

- **Source**: docs/threat-model.md:70-74; docs/self-hosting.md:101-107.
- **Checked by**: `thrum-server` `ratelimit` tests and `client_ip` unit
  tests.
- **Could break under**: a proxy list that includes the client's own
  network; IPv6 and IPv4-mapped addresses; limits held in memory and lost
  on restart.

## Server authorization

### P20. Only members can send to or read from a conversation

- **Source**: decision 0006 (the server "enforces fan-out"); implied by
  docs/self-hosting.md:200-201.
- **Checked by**: `thrum-server`
  `conversations::sending_requires_membership_and_a_real_conversation`; the
  `authorization` tests, which walk every route without a session, as an
  account that is not in the conversation, and as a member who was removed,
  and fail when a route is added that they do not list.
- **Could break under**: a route added without the membership check;
  a member removed while their WebSocket is open; catch-up delivery after
  removal.

### P21. Only the admin can add, remove, rename, mint or revoke invites, and hand the role over

- **Source**: decision 0007 choice 1; decision 0030.
- **Checked by**: `thrum-server` `groups::rename_is_admin_only`,
  `members::only_the_admin_can_add_members`,
  `groups::only_the_admin_can_remove_members_and_revoke_invites`. A member
  who is not the admin gets 403; a non-member gets the 404 of a
  conversation that does not exist. `handover` covers the role moving to
  another member: all of these and the restart then belong to the new admin,
  requests of the former one that are under way are refused, and their invites
  and unanswered requests end. `thrum-cli` `handover` and the web e2e test "an
  admin hands a group over, and the new admin runs it" do the same with the
  clients.
- **Could break under**: ownership transfer on account deletion (decision
  0010) leaving the wrong admin or none; a new admin-only change that does not
  check for the admin while it holds the conversation.

### P22. Invites expire and stop at their use limit, and revoking an unknown token looks the same as revoking a real one

- **Source**: decision 0007 choice 2; docs/self-hosting.md:114-116;
  CHANGELOG.md (0.2.0, Added).
- **Checked by**: `thrum-server` `groups::invite_roundtrip`,
  `invites_expire_and_honor_a_use_limit`;
  `membership_races::a_one_use_invite_admits_one_of_many_at_once`.
- **Could break under**: two redemptions at the same moment; clock
  changes.

### P23. Blocking stops new shared conversations and invites in both directions

- **Source**: decision 0007 choice 3.
- **Checked by**: `thrum-server` `groups::blocks_prevent_new_shared_conversations`
  covers creating a conversation from either side of a block, and the
  blocked user redeeming the blocker's invite; `thrum-cli` e2e
  `blocking_stops_new_shared_conversations`. `thrum-server`
  `groups::a_block_holds_in_both_directions_for_invites_and_adds` covers the
  blocker redeeming the blocked user's invite, and an admin adding either of
  them beside the other; `membership_races` covers the same at once.
  `requests::a_block_made_since_the_request_refuses_the_answer` covers a
  request that was waiting.

### P24. A conversation never exceeds the member cap

- **Source**: docs/self-hosting.md:111; CHANGELOG.md (0.2.0, Added).
- **Checked by**: `thrum-server` `groups::group_member_cap_is_enforced`
  covers creation and direct adds;
  `requests::waiting_requests_are_capped_and_hold_their_place` covers
  requests that wait.
- **Could break under**: every path that adds a member; two joins at the
  same moment.

### P25. A blob can be fetched by any logged-in device that knows its id, and by nobody else

- **Source**: decision 0008 choice 3.
- **Checked by**: `thrum-server` `blobs::rejects_unauthenticated`,
  `upload_and_fetch_roundtrip`, `rejects_bad_ids`,
  `fetch_unknown_blob_is_not_found`.
- **Could break under**: predictable ids; ids exposed in logs or error
  bodies.

### P42. Someone new becomes a member only by accepting, and gets nothing of the conversation before

- **Source**: decision 0026; docs/self-hosting.md; docs/threat-model.md,
  network attacker.
- **Checked by**: `thrum-server` `requests::*` (what a request shows, that
  no message reaches the person asked, declining, withdrawing, blocks, the
  caps, and who is new to whom) and
  `membership_races::an_acceptance_and_a_redemption_at_once_respect_blocks`,
  on both databases; `thrum-cli` `requests::*`; the web e2e tests "someone
  new joins only after accepting, and reads what comes after" and "a request
  can be declined, taken back, or answered with a block".
- **Could break under**: a new path that adds a member; ownership passing to
  another member.

## Delivery

### P26. No acknowledged message is lost, and each device gets each message once

- **Source**: CHANGELOG.md (0.1.0: "an offline queue that replays
  undelivered messages, and delivery acknowledgements");
  docs/threat-model.md:28-30.
- **Checked by**: `thrum-server`
  `restart::a_crash_loses_no_message_and_repeats_only_what_was_not_acknowledged`
  (the server is killed between send and acknowledgement),
  `ws::live_delivery_and_ack_stop_queueing`,
  `catch_up_replays_undelivered_messages`,
  `sender_is_not_delivered_own_message`,
  `the_queue_ends_with_a_caught_up_marker`; `thrum-cli`
  `catch_up::sync_after_a_missed_add_does_not_fork_the_group` (a device
  returning after a missed add applies it before planning its own) and
  `restore::a_device_restored_from_an_old_backup_can_still_be_invited`;
  `thrum-cli` `commit_order::a_commit_that_lost_its_epoch_is_dropped`,
  `a_commit_whose_reply_was_lost_is_merged_when_it_comes_back`,
  `a_member_removed_and_added_again_joins_the_current_group`,
  `a_message_that_arrives_before_its_commit_is_kept_for_later` (decision
  0019); `thrum-core`
  `a_message_from_a_later_epoch_waits_for_the_commit_before_it`;
  `thrum-server` `commit_order::*` (one commit per epoch, decision 0018).
  A new member's first messages (decision 0025): `thrum-server`
  `commit_order::a_welcome_is_stored_with_its_commit_or_not_at_all`;
  `thrum-cli`
  `commit_order::a_message_that_overtakes_the_welcome_is_kept_for_later` and
  `large_handshakes::a_blob_still_being_stored_is_waited_for`; the web e2e
  tests "a message pushed ahead of the welcome it needs is read after it"
  and "payloads that lead nowhere are dealt with once".
  `mls::tests::a_duplicate_is_ignored_and_the_next_message_reads` and the web
  e2e test "a message delivered twice shows once, and its sender's next one
  arrives" cover a second copy. `thrum-cli`
  `cut_connections::whichever_frame_a_connection_is_lost_at_each_message_is_shown_once`
  loses the connection at each frame of a catch-up, in both directions,
  closed or gone silent. A request that reaches the server twice (decision
  0029): `thrum-server`
  `commit_order::a_repeated_send_gets_its_id_again_after_a_commit` and
  `copies_of_a_send_at_once_are_stored_once`, and `thrum-cli`
  `send_epoch::a_message_whose_request_is_repeated_after_a_commit_shows_once`,
  on both databases.
- **Could break under**: a crash between storing and fan-out; an ack for a
  message the device never processed; a client that takes a lost connection
  for the end of the queue.

### P41. A message is taken only in the group's current epoch

- **Source**: decision 0024.
- **Checked by**: `thrum-server`
  `commit_order::a_message_from_an_epoch_a_commit_took_is_refused` and
  `deletion_races::a_message_waits_for_a_commit_that_is_being_taken`, on both
  databases; `thrum-cli`
  `send_epoch::a_member_added_back_does_not_send_into_the_group_it_was_removed_from`
  and `a_message_overtaken_by_a_commit_is_encrypted_again`; the web e2e
  tests of the same two cases.
- **Could break under**: a client that leaves the epoch out; a server
  restored from an old backup, whose epoch is behind its members' groups; a
  group that changes faster than a device can catch up.

### P43. A conversation whose devices have all dropped its group can be used again

- **Source**: decision 0027.
- **Checked by**: `thrum-core`
  `mls::tests::a_restart_brings_back_a_group_nobody_is_in` and
  `a_welcome_the_server_cannot_know_is_refused`; `thrum-server`
  `commit_order::only_the_admin_restarts_a_group_and_what_came_before_is_stale`
  and `thrum-cli` `restart::*`, on both databases; the web e2e test "an admin
  restarts a group nobody is in, without the member they removed".
- **Could break under**: an admin who never comes back; a server restored
  from a backup made before the restart.

### P27. Undelivered messages are deleted after seven days, and delivered messages are not kept

- **Source**: docs/self-hosting.md:122-124; `crates/server/src/messages.rs`
  (`cleanup_expired`).
- **Checked by**: `thrum-server` `ws::expired_undelivered_messages_are_dropped`;
  `retention::a_message_goes_when_its_last_recipient_has_it`,
  `acknowledgements_at_once_leave_no_message`,
  `a_message_to_nobody_is_not_stored`,
  `expired_and_orphaned_messages_are_swept`, and
  `what_was_sent_is_forgotten_after_a_while`, on both databases.

### P28. Clients drop MLS messages they cannot process instead of failing

- **Source**: decision 0006 choice 8.
- **Checked by**: the fuzz tests in P9; `thrum-core` `mls::tests`
  `a_duplicate_is_ignored_and_the_next_message_reads`,
  `a_message_reads_for_ten_epochs_after_its_own`, and
  `a_commit_that_is_not_encrypted_is_ignored`; the web e2e tests of messages
  that can never be read and of one delivered twice.

## Storage and operations

### P29. SQLite and PostgreSQL behave the same

- **Source**: README.md:11; docs/self-hosting.md:135; decision 0009.
- **Checked by**: the whole `thrum-server` and `thrum-cli` suites run on
  both in CI.
- **Could break under**: ordering ties; case-insensitive usernames;
  transaction isolation differences under concurrency.

### P30. Migrations run automatically, are forward-only, and upgrade earlier databases

- **Source**: docs/self-hosting.md:193-194; decision 0009 (Consequences).
- **Checked by**: `thrum-server` `upgrade` opens databases that the 0.1.0
  and 0.2.2 releases' own server and CLI made, on SQLite and PostgreSQL, and
  checks that sessions, passwords, queued messages, blocks, invites and
  retired names carry over. Clients start over with fresh state (P39).
- **Could break under**: an interrupted migration; a migration that rewrites
  data.

### P31. Export holds everything the server knows about the account, and payloads stay ciphertext

- **Source**: decision 0010 (Export).
- **Checked by**: `thrum-server` `export::an_export_holds_everything_the_server_stores`
  (an account that has used every feature, column by column) and
  `every_column_is_exported_or_has_a_reason` (a table or column added later
  fails until it is listed), on both databases; `account::export_empty_account`,
  `export_requires_auth`;
  `membership_policy::an_export_holds_only_the_callers_own_traffic` and
  `an_export_holds_what_the_caller_sent_in_a_conversation_they_left`; the web
  e2e test "an account's data can be downloaded, and the account deleted".
- **Could break under**: a write that lands between the pages of messages
  (documented in decision 0010).

### P32. Account deletion removes everything listed in decision 0010 and needs the password

- **Source**: decision 0010 (Deletion).
- **Checked by**: `thrum-server` `account::delete_account_wrong_password`,
  `delete_account_removes_everything`,
  `delete_account_transfers_ownership`,
  `delete_account_hands_ownership_to_the_first_joiner_within_a_second`;
  `account_deletion::deletion_while_another_device_sends_is_all_or_nothing`
  `signing_out_for_a_deletion_does_not_wait_for_sends` and
  `deleting_an_account_removes_its_blob_objects`, and
  `deletion_races::no_request_fails_while_an_account_is_deleted`, on both
  databases; `shutdown::a_deleted_account_does_not_linger_in_the_file`; the
  web e2e test "an account's data can be downloaded, and the account
  deleted".
- **Could break under**: a new request that locks rows out of order
  (decision 0028); PostgreSQL cascade differences.

### P33. Blobs expire after the retention period, and uploads respect size and daily quota

- **Source**: decision 0008 choices 4 and 6; docs/self-hosting.md:91-93.
- **Checked by**: `thrum-server` `blobs::sweeper_removes_expired_blobs`,
  `rejects_oversized_and_empty_blobs`, `enforces_daily_quota`,
  `upload_reuses_are_conflicts`,
  `account_deletion::overlapping_uploads_of_one_id_keep_the_object`,
  `resource_limits::parallel_uploads_stay_within_the_daily_quota`, and the
  unit test `blobs::sweep_tests::failed_object_deletes_are_retried_not_forgotten`.
- **Could break under**: concurrent uploads at the quota boundary; the day
  rolling over during an upload.

### P44. With a passphrase, nothing a client saves can be read without it

- **Source**: decision 0031; docs/threat-model.md, stolen device.
- **Checked by**: `thrum-core` `vault::tests::*` (only the passphrase opens a
  record, and only under its own name); `thrum-cli`
  `saved::tests::a_crash_leaves_every_file_old_or_every_file_new` and
  `a_passphrase_is_set_changed_and_removed`; `passphrase::*`, which looks for
  the token, the keys, the conversation, and message texts in every file; the
  web e2e tests "a passphrase encrypts what the browser saves, and is asked
  for after a reload", which does so in the browser's database, and "a
  forgotten passphrase means starting over as a new device".
- **Could break under**: a new file or record that a client saves without the
  vault; a log or a temporary file that holds what is encrypted elsewhere.

## Deployment and web client

### P34. Out of the box the server listens on loopback only and warns otherwise

- **Source**: docs/self-hosting.md:36-43 and 88; CHANGELOG.md (0.2.0,
  Security).
- **Checked by**: `thrum-server`
  `startup::the_image_default_bind_gets_a_note_and_a_chosen_one_a_warning`.
  `startup::the_default_bind_is_loopback` checks the address itself.

### P35. The container runs as an unprivileged user and Compose publishes on loopback only

- **Source**: docs/self-hosting.md:24-34.
- **Checked by**: `scripts/test-container.sh`, a CI job. It starts the image
  with the Compose file and checks the server's user, its capabilities, the
  read-only root, that no program is setuid, that the port answers on
  loopback only, and that data survives the container, on both databases.

### P36. The web client and API send a strict Content-Security-Policy and framing, sniffing and referrer protection

- **Source**: docs/self-hosting.md:118-120; CHANGELOG.md (0.2.0, Security).
- **Checked by**: `thrum-server` `health::healthz_answers_ok` checks the API
  response headers, and `startup::the_web_client_is_served_with_the_security_headers`
  those of the static files; the web e2e test "the built client works under
  the server's security policy" runs the built client in a browser, where a
  violation is a failure.

### P37. The web client offers its source

- **Source**: README.md (License); docs/self-hosting.md:112 and 120;
  decision 0003.
- **Checked by**: the Playwright e2e test (`web/tests/e2e.spec.ts`) checks
  the source link.

### P38. Malformed frames, envelopes and attachment names cannot crash a client or the server, and a received name cannot escape the download directory

- **Source**: docs/threat-model.md:63-68; decision 0011.
- **Checked by**: `thrum-core` and `thrum-server` fuzz tests;
  `thrum-cli` `fuzz_sanitize_and_save_stay_inside_the_directory`;
  libFuzzer targets in `fuzz/`.
- **Could break under**: HTTP and WebSocket request parsing outside the
  listed parsers (decision 0011 leaves them to axum and serde); the web
  client rendering a name or message as HTML.

## Post-quantum key agreement

### P39. All key agreement in a conversation is hybrid ML-KEM-768 and X25519

- **Source**: decision 0023 choices 1-3; docs/threat-model.md (network
  attacker).
- **Checked by**: `thrum-core` `post_quantum::the_one_suite_is_the_hybrid_one`,
  `every_key_package_and_group_uses_the_hybrid_suite`,
  `a_classical_key_package_is_refused_everywhere`,
  `a_classical_welcome_is_refused`,
  `state_from_before_the_switch_is_refused_with_a_clear_error`;
  `thrum-server` `keypackages::a_key_package_of_another_ciphersuite_is_refused`;
  `thrum-cli` `old_state::old_state_gives_the_documented_error`; the web
  e2e test "a device saved before post-quantum key agreement asks to start
  over".
- **Could break under**: an OpenMLS update that renumbers or drops the
  draft suite (the versions are pinned exactly; issue #63 moves to the
  final code point); a new path that builds a key package or group without
  the one suite; a server that hands out packages stored before the switch.

### P40. An MLS payload too large for one message still arrives, through the blob store

- **Source**: decision 0023 choice 5.
- **Checked by**: `thrum-core`
  `post_quantum::a_welcome_for_a_thousand_leaves_travels_as_a_blob_and_opens`
  and the `envelope` tests; `thrum-cli`
  `large_handshakes::commits_and_welcomes_past_the_message_limit_go_as_blobs`
  and `a_blob_that_does_not_match_its_digest_is_dropped_without_blocking`;
  the web e2e test "messages that can never be read are dropped, not
  replayed" (malformed and missing blobs). Partial: the 1,000-leaf Welcome
  is built and opened in the core test, not sent through a running server,
  and the web client's sending side is covered only by the shared core
  code.
- **Could break under**: blob retention shorter than the queue's seven
  days; an admin who reaches the daily upload quota adding many devices to
  a group at the caps; a queued message whose blob was deleted with its
  sender's account.

## Documented limitations

These are claims about what Thrum does not protect. A test campaign checks
that each limit is no wider than stated.

- **L1.** The server sees metadata: rosters, sizes, timing and addresses
  (docs/threat-model.md:26-27).
- **L2.** The server can drop, delay, reorder and censor messages
  (docs/threat-model.md:28-30).
- **L3.** A malicious server can substitute a device at an account's first
  sight; key transparency is out of scope (docs/threat-model.md:44-47).
- **L4.** TLS is an operator's job and not enforced in code
  (docs/threat-model.md:57-62).
- **L5.** Client state is encrypted at rest only if the person sets a
  passphrase (P44). Even then, attachments and exports they saved, a device
  taken while Thrum is open, and remains on the disk from before are not
  covered (docs/threat-model.md, stolen device; decision 0031).
- **L6.** Withdrawn: someone new is asked before they are added (P42, #17).
  What remains is that a stranger can make a request appear, with their
  username in it (decision 0026, Consequences).
- **L7.** A leaked blob id lets anyone logged in fetch that ciphertext
  (decision 0008, Consequences).
- **L8.** Against the operator, the web client protects only while the
  operator serves an honest build: it runs whatever the server's origin
  sends. The CLI does not depend on this (docs/threat-model.md, curious
  server operator; docs/self-hosting.md, "What the operator can and cannot
  see"; #25).
- **L9.** Whether a username exists is public: registration answers
  `username_taken`, and any signed-in user can list a name's devices
  (docs/threat-model.md, network attacker; #25). P17 covers login timing
  only.
- **L10.** Session tokens do not expire; a token lives until logout,
  revocation or account deletion (docs/threat-model.md, stolen device).
- **L11.** A last-resort key package's init key is reused for every group
  joined through it until the device tops up (docs/threat-model.md,
  curious server operator).
- **L12.** Signatures are Ed25519 only. Someone who can break it can forge
  as a member from then on, but cannot read traffic recorded earlier
  (decision 0023 choice 7; docs/threat-model.md, out of scope).
- **L13.** Whether a connection's TLS is post-quantum depends on the
  operator's proxy; the CLI offers `X25519MLKEM768` first and accepts a
  classical exchange (decision 0023 choice 6; docs/self-hosting.md).

## Documentation corrections found while writing this list

All three are corrected (#25).

- docs/self-hosting.md:162 said WebSocket connections go to `/ws`; the
  route is `/v1/ws`. The nginx example proxies `/`, so it worked either way.
- docs/threat-model.md:101-103 said forgery is "exercised by M3 tests";
  it now names the relabeling test and leaves leaf forgery to OpenMLS. See
  P7.
- docs/threat-model.md:23-25 said plaintext is "tested in M3 by scanning
  the server database". Until this list was written, that scan read a file
  that held no rows; it now reads the database and its write-ahead log.
  See P1.
