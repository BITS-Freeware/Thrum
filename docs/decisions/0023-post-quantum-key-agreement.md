# Decision 0023: Post-quantum key agreement

Date: 2026-12-04
Status: proposed

## Context

Everything a Thrum conversation keeps secret rests on one key agreement:
X25519, through the HPKE that MLS uses. Thrum runs MLS with
`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` (decision 0006, choice 3):

- a key package carries an X25519 init key, and a Welcome encrypts the
  joiner's group secrets to it;
- every commit with an update path encrypts fresh path secrets to X25519
  keys in the ratchet tree;
- every epoch's message keys come from those secrets, and attachment keys
  travel inside MLS application messages (decision 0008).

Anyone who records this traffic today and can later break X25519 reads
every Welcome and every path secret, and from them every message and
attachment key. Signatures (Ed25519) are a smaller risk: a forgery is
only possible after X25519-class keys fall, and cannot reach back into
recorded traffic.

The transport is separate. The CLI reaches the server through `reqwest`
and `tokio-tungstenite` on `rustls` with the `ring` provider, which offers
only classical key exchange. The web client uses the browser's TLS, and
the server terminates no TLS itself: the operator's proxy does
(`docs/self-hosting.md`).

## Choices

1. **One hybrid ciphersuite.** New groups use
   `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`. Its KEM is X-Wing,
   which combines ML-KEM-768 and X25519, so a break of either half leaves
   the other standing. The AEAD, hash and signature scheme are those of
   today's suite, so only key agreement changes, and a device keeps its
   Ed25519 signing key. The implementation is `openmls_rust_crypto` 0.6
   with its `draft-ietf-mls-pq-ciphersuites` feature, which uses the
   RustCrypto `ml-kem` and `x-wing` crates through `hpke-rs`. These crates
   are already in `Cargo.lock`, build for `wasm32-unknown-unknown`, and add
   no second crypto provider.

   The suite's code point, `0x004F`, is provisional: it is the first entry
   of the IETF draft `draft-ietf-mls-pq-ciphersuites`, and OpenMLS plans to
   adopt the draft's final code points. Thrum pins `openmls` to an exact
   version, and a code point change is handled as another suite upgrade
   (choice 4), never by rewriting stored state. Thrum talks only to Thrum,
   so a draft code point costs no interoperability that Thrum claims.

   Not chosen: `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (`0x004D`),
   from an expired draft and available only through the `libcrux`
   provider; and the pure ML-KEM suites, which drop the classical half.

2. **Protocol version 2 and capabilities.** A version 2 client uploads key
   packages in both suites, and every leaf node it creates lists both
   suites in its signed capabilities. The server reads the suite from each
   uploaded key package, keeps the stock per suite, and hands out a key
   package of the suite the caller asks for. Login reports the client's
   protocol version so the server can tell an old device from a new one.

3. **New conversations.** The creator fetches a hybrid key package for
   every device and creates a hybrid group. A classical key package whose
   signed capabilities list the hybrid suite is refused: its device can
   speak hybrid, so the server withheld the hybrid package, and the
   creator asks again. Only a device whose capabilities lack the hybrid
   suite (an old client) can make a conversation start classical, and the
   clients show it as classical and name the device that holds it back.

4. **Existing conversations move to a new group.** MLS fixes a group's
   suite for life, so an upgrade starts a new group for the same
   conversation:
   - The MLS group id becomes the conversation id plus a generation number.
     Generation 1 keeps today's group id bytes, so nothing stored changes.
   - A version 2 device sends a self-update in each of its groups that
     adds the hybrid suite to its capabilities.
   - When every leaf of the current group lists the hybrid suite, any
     member may claim the upgrade with the epoch it is in. The server
     grants one claim per generation, as it takes one commit per epoch
     (decision 0018).
   - The claimant derives a 32-byte key from the old group's exporter
     (label `thrum pq upgrade`, context the new group id), creates the
     hybrid group with that key as an external pre-shared key, and adds
     every device on the server's roster with hybrid key packages.
   - Each joiner derives the same key from its own copy of the old group
     and checks the Welcome against the roster as for any Welcome
     (decision 0014). A device that was not in the old group at that epoch
     cannot derive the key and cannot join, so the server cannot insert
     anyone through an upgrade.
   - After joining, a device sends only in the new group. It still reads
     what arrives for the old group until its queue is empty, then deletes
     the old group's state.

   RFC 9420's ReInit proposal is the protocol's own tool for this, but
   OpenMLS 0.9.2 does not implement it. The exporter-derived key gives the
   same guarantee, that only the old group's members enter the new one.
   If OpenMLS ships ReInit, a later decision may move to it.

5. **Large handshake messages travel as blobs.** Hybrid key material is
   larger: a key package grows from 297 to 2,667 bytes, and a Welcome with
   the ratchet tree from 36 KB to 270 KB at 100 leaves. With the default
   caps of 50 members and 20 devices each, a group can reach 1,000 leaves,
   and its Welcome then exceeds `THRUM_MESSAGE_MAX_BYTES` (256 KiB) in
   either suite once base64-encoded in the envelope, the classical one at
   about 550 leaves. An MLS payload larger than the message limit is
   uploaded as a blob, already encrypted by MLS, and the envelope carries
   the blob id in place of the data. Blob size and quota limits apply as
   for attachments.

6. **Old clients have a deadline.** During one release cycle the server
   serves version 1 and version 2 clients, and conversations with a
   version 1 device stay classical. The release after that refuses version
   1 logins and classical key packages for new groups, and the CLI and web
   client tell the user which of their conversations are still classical
   and why.

7. **Transport.** The CLI moves `reqwest` and `tokio-tungstenite` to the
   `rustls` `aws-lc-rs` provider, whose default key exchange prefers
   `X25519MLKEM768` and falls back to X25519. The self-hosting guide asks
   for a proxy that offers `X25519MLKEM768` (nginx built with OpenSSL 3.5
   or later, Caddy 2.10 or later) and shows how to check it.

8. **Signatures stay Ed25519 for now.** Hybrid or ML-DSA credentials need
   new signing keys for every device and are not settled in the MLS
   drafts. A later decision takes them up.

## Consequences

- What is sent after a conversation's upgrade is protected against a
  future break of X25519. What was recorded before it is not, and neither
  are attachments sent before it while their blobs remain (30 days by
  default).
- The threat model's out-of-scope entry "post-quantum key agreement beyond
  what OpenMLS itself provides" is replaced by a promise in
  `docs/PROMISES.md`: a conversation whose devices all run protocol
  version 2 uses hybrid key agreement, and the clients show which
  conversations do.
- Key package storage per device grows about ninefold. Commits with an
  update path grow about eightfold.
- The upgrade adds a server route, a per-generation claim, and a group id
  change that every client must handle; the simulator checks it with
  mixed-version devices before release.
