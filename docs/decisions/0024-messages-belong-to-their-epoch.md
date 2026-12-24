# Decision 0024: A message is taken only in the group's current epoch

Date: 2026-12-23
Status: accepted

## Context

The server took one commit per epoch (decision 0018) but any message at any
time. A device whose group was behind could still send, and its message
went to people who could not read it, or to someone who should not.

- A member who is removed and added again keeps the old group until the new
  welcome arrives. A message sent before then was encrypted in a group the
  others had removed that member from. Nobody could read it, and the CLI
  reported it as sent.
- A message on its way when a removal takes the epoch is encrypted to the
  removed device as well as to those who stay.

The web client asked the server for its epoch before each send, which cost
a request each time and still left the second case open, since a commit can
be taken between the answer and the send. The CLI did not ask (decision
0021).

## Choices

1. **A client says which epoch a message was encrypted in.** It sends an
   application message with `?epoch=N`, as it sends a commit with
   `?commit_epoch=N`. A welcome belongs to its commit and has no epoch of
   its own (decision 0025). A request with both is refused with `400
   two_epochs`.
2. **The server refuses a message whose epoch a commit already took**, with
   `409 stale_epoch`. It reads the epoch in the transaction that stores the
   message, under a lock that waits for a commit being taken, and stores
   nothing when it refuses.
3. **The sender catches up and encrypts again.** The commit that took the
   epoch was queued for the device before the refusal, so a catch-up
   applies it, and the message is encrypted for the group as it is now.
   After five refusals in a row the send fails and says so.
4. **A device that cannot catch up does not send.** If the group is still in
   the refused epoch after the catch-up, the commit was never queued for
   this device. It asks to be welcomed again, as in decision 0021, and the
   send fails with a message that says it was not sent.
5. **An add answers the request too.** A device that asked while it had no
   leaf in the group comes back through an ordinary add. That commit lists
   the device in `rejoined`, so the next member to sync does not replace the
   leaf it just got.
6. **One commit answers at most 64 requests**, which is what the server
   accepts. A client with more to answer leaves the rest for its next sync,
   where it used to have the whole commit refused.

## Consequences

- Once the server has taken a removal, it takes no message that the removed
  device's keys can read. A server that lies about epochs can still deliver
  such a message, as it could before.
- The web client no longer asks for the epoch before each send. A send
  costs one request, and a catch-up only when it is refused.
- The server learns the epoch of each message. An MLS message already
  carries its epoch in the clear.
- The epoch is optional, so a client that leaves it out is not checked.
