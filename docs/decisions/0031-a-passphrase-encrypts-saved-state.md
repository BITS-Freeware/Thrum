# Decision 0031: A passphrase can encrypt what a client saves

Date: 2026-12-27
Status: accepted

Adds what choice 9 of decision 0006 left for later, and narrows limitation L5.

## Context

A client saves its session token, its private keys, its messages, and what it
remembers about other devices. The CLI keeps them in files that only their
owner can read, and the web client in the browser's database. Whoever gets
hold of the disk, a backup, or an unlocked computer reads all of it. Full-disk
encryption protects a computer that is switched off, but not one that somebody
else can use, and not a copy of the files.

## Choices

1. **Each device can have a passphrase, and does not need one.** The CLI has
   `thrum passphrase set` and `thrum passphrase remove`, and the web client
   has them on its Account page. It is not the account's password: it never
   leaves the device, and the server does not know that there is one.
2. **It covers everything the client saves**: the session, the MLS keys, the
   message store with its attachment keys, and the trust decisions. Files that
   a person saves with `thrum fetch`, `thrum export`, or a browser download are
   theirs to keep where they like, and stay as they are.
3. **Argon2id turns the passphrase into the keys**, with 64 MiB, three passes,
   one lane, and a random salt, following RFC 9106 for a machine with little
   memory. A browser takes about a second. AES-256-GCM encrypts each file or
   record with a random nonce, and binds it to its name, so that one cannot
   stand in for another. Both clients use the same code in the core. The
   parameters are saved with the salt, so later versions can raise them.
4. **A passphrase has at least eight characters.** Someone with a copy of the
   files can guess as often as they like, so the clients recommend a few words.
5. **Either everything is encrypted or nothing is.** With a passphrase, a
   client refuses a file that is not encrypted, or is encrypted under another
   one. While it is locked, it neither reads nor saves anything.
6. **Changing the passphrase makes new keys and encrypts everything again.**
   Keeping the old keys under a new passphrase would be quicker, but whoever
   had an old copy and the old passphrase could go on reading.
7. **A crash leaves everything as it was, or everything changed.** The browser
   does it in one transaction. The CLI writes the new files beside the old
   ones, then a marker that says they are complete, and then moves them into
   place. The next command finishes the move, or drops new files without a
   marker.
8. **The browser's records have stand-ins for their keys.** A record is kept
   under a keyed hash (HMAC-SHA-256) of its conversation and message ids, so
   that the database does not say who somebody writes with.
9. **The CLI asks on the terminal, or reads the passphrase from a file** with
   `--passphrase-file` (`-` for standard input). It takes none on the command
   line, where other users of the machine could see it. `thrum login
   --protect` starts with a passphrase, so that nothing is ever saved without.
10. **The browser asks when the page loads.** The keys are only in the page's
    memory, so closing or reloading the page locks it.
11. **A lost passphrase cannot be recovered.** The device starts over as a new
    one, without its messages. The web client offers that where it asks.

## Consequences

- A device that is stolen while Thrum is open is not protected, and neither is
  one with software on it that reads the memory or the keyboard.
- Setting a passphrase does not wipe the disk. Parts of files and records from
  before can remain in free space, in the browser's own logs, and in backups.
- The number and the size of the records can still be seen, and that Thrum is
  used.
- Whoever can write to the disk can put back an older copy that was encrypted
  under the same passphrase. The client then finds itself behind and asks to
  be let in again (decision 0021).
- Every CLI command takes a fraction of a second longer.
- The web client's code comes from the server, so the passphrase does not
  protect against its operator (limitation L8).
