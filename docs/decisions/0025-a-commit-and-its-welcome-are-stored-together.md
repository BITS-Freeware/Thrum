# Decision 0025: A commit and its welcome are stored together

Date: 2026-12-23
Status: accepted

Replaces choice 6 of decision 0018 and choices 3 and 4 of decision 0019, and
adds to choice 5 of decision 0023.

## Context

A device that added someone sent the commit, waited for the server to take
it, and sent the welcome in a second request (decision 0018, choice 6). Two
things could go wrong between the two:

- Another member already in the new epoch could send a message before the
  welcome was stored. The server's queue then held the message first. The
  new member had no group for it, so the CLI acknowledged and dropped it.
  The message was lost, although its sender was told it was sent and it was
  encrypted for the new member too.
- The adding device could stop. It kept the welcome and sent it with its
  next change, which might come much later. Until then the new member was in
  the group for everyone else and could read nothing.

The web client did not drop such a message, but it never gave up on it
either. A message for a group the device would never join was offered again
on every connection until it expired.

## Choices

1. **One request carries both.** The body of a commit with `?welcome=N` is
   the commit followed by its welcome, which is the last N bytes. The
   server stores both in one transaction, or neither: a commit that lost its
   epoch takes its welcome with it, and a retry of the commit the server took
   stores nothing again. `N` without `commit_epoch`, or one that leaves no
   commit or no welcome, is refused with `400 bad_welcome`.
2. **The commit comes first.** It is queued for every device, the sender's
   included, and the welcome for every device but the sender's. Every message
   of the new epoch is stored after both, so in the order the server stored
   them, whatever a new member can read comes after the welcome.
3. **The message limit holds for each part.** A part too large for one
   message goes to the blob store, as before (decision 0023, choice 5).
4. **A message for a group the device does not have is early**, like one from
   a later epoch (decision 0019). `process_incoming` returns
   `Incoming::Early` for it. A commit for such a group is still ignored: the
   welcome stored with it carries the state it led to.
5. **Both clients treat an early message the same way.** Frames pushed at the
   same moment can still overtake each other, so a live one is left queued up
   to three times, and the client connects again for the queue in the server's
   order. In that queue an early message needs something that is not coming,
   and is dropped.
6. **The web client ends a connection at the first message it could not
   apply**, as the CLI does. It used to go on with the messages after it,
   which may need it, and choice 5 would now drop those. It waits longer
   before each new connection until one gets through the queue.
7. **A blob counts as sent once it can be fetched.** After `409 blob_exists`
   the sender fetches the blob and compares it before it sends the payload
   that names it. An earlier try whose answer was lost may still be storing
   the bytes, and whoever read the payload first would find nothing and drop
   it.
8. **A client downloads the blob of a payload it has dealt with only once.**
   MLS never sends the same bytes twice, so another payload that names the
   same blob has nothing new in it.

## Consequences

- A device that joins can read every message sent after it was added,
  whoever sent it.
- A device that stops after its add leaves nothing to finish.
- The server learns how large a welcome is and which commit it belongs to. It
  could tell both from size and timing before.
- The body limit of the send route is twice the message limit, plus room for
  a few bytes more. Each part, and a message sent alone, is still held to the
  message limit.
