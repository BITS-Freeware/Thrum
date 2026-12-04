# Decision 0023: Post-quantum key agreement

Date: 2026-12-04
Status: accepted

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

No Thrum server is known to be in use, so the change does not need to
carry existing conversations, key packages or client state forward.

## Choices

1. **One hybrid ciphersuite replaces the classical one.** Thrum's only
   ciphersuite becomes `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`.
   Its KEM is X-Wing, which combines ML-KEM-768 and X25519, so a break of
   either half leaves the other standing. The AEAD, hash and signature
   scheme are those of the old suite, so only key agreement changes. The
   implementation is `openmls_rust_crypto` 0.6 with its
   `draft-ietf-mls-pq-ciphersuites` feature, which uses the RustCrypto
   `ml-kem` and `x-wing` crates through `hpke-rs`. These crates are already
   in `Cargo.lock`, build for `wasm32-unknown-unknown`, and add no second
   crypto provider.

   Not chosen: `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (`0x004D`),
   from an expired draft and available only through the `libcrux`
   provider; and the pure ML-KEM suites, which drop the classical half.

2. **No second suite, no negotiation.** Clients create, join and accept
   only the hybrid suite, and MLS already refuses a key package of another
   suite in a group. The server refuses to store a key package of any
   other suite, so a lying or misconfigured server has nothing classical
   to hand out. With one suite there is no downgrade to defend against
   and no capability to advertise.

3. **A clean break, not a migration.** The release that makes this change
   is incompatible with earlier clients and servers. A client refuses MLS
   state saved under the old suite with an error that says to start over
   with a fresh state directory (or browser storage), rather than failing
   later in a less clear way. Nothing converts old groups.

4. **The code point is provisional, and is settled before Thrum has
   users.** `0x004F` is the first entry of the IETF draft
   `draft-ietf-mls-pq-ciphersuites`, and OpenMLS plans to adopt the
   draft's final code points. Thrum pins `openmls` to an exact version.
   Moving to the final code point costs nothing while no server is in use;
   once one is, it needs a way to move live groups to a new suite. That
   switch is tracked in issue #63, to be done before the first
   deployment that has to keep its data, or replaced then by a decision
   on how live groups change suite.

5. **Large handshake messages travel as blobs.** Hybrid key material is
   larger: a key package grows from 297 to 2,667 bytes, and a Welcome with
   the ratchet tree from 36 KB to 270 KB at 100 leaves. With the default
   caps of 50 members and 20 devices each, a group can reach 1,000 leaves,
   and its Welcome then exceeds `THRUM_MESSAGE_MAX_BYTES` (256 KiB) once
   base64-encoded in the envelope; the classical suite already did at
   about 550 leaves. An MLS payload larger than the message limit is
   uploaded as a blob, already encrypted by MLS, and the envelope carries
   the blob id in place of the data. Blob size and quota limits apply as
   for attachments.

6. **Transport.** The CLI moves `reqwest` and `tokio-tungstenite` to the
   `rustls` `aws-lc-rs` provider, whose default key exchange prefers
   `X25519MLKEM768` and falls back to X25519. The self-hosting guide asks
   for a proxy that offers `X25519MLKEM768` (nginx built with OpenSSL 3.5
   or later, Caddy 2.10 or later) and shows how to check it.

7. **Signatures stay Ed25519 for now.** The only post-quantum signature
   suite OpenMLS offers (ML-DSA-44) drops the classical half, and hybrid
   signatures are not settled in the MLS drafts. A later decision takes
   them up.

## Consequences

- Every conversation is protected against a future break of X25519 from
  its first message.
- The threat model's out-of-scope entry "post-quantum key agreement beyond
  what OpenMLS itself provides" is replaced by a promise in
  `docs/PROMISES.md`: all key agreement in a conversation is hybrid
  ML-KEM-768 and X25519.
- Clients and servers from before this change cannot talk to those after
  it, and old client state is not carried over.
- Key package storage per device grows about ninefold. Commits with an
  update path grow about eightfold.
