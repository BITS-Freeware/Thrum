# Decision 0029: A repeated send is one message

Date: 2026-12-26
Status: accepted

Extends the retry rule of decision 0018 to every commit and message.

## Context

A request can reach the server twice, for example when something between the
client and the server sends it again. If a commit was taken between the two
copies, the server stored the first copy and refused the second with `409
stale_epoch` (#76). When the client got only the second answer, it caught up
and encrypted the message again, as decision 0024 says. The server took that
too, and everyone read the message twice.

The same could happen to a commit. The server knew a repeat of the last
commit it took, but not of one before it. The client then dropped a commit
the others had applied, and had to ask to be welcomed again.

The stored messages cannot tell a repeat, because the server deletes a
message once every device has it.

## Choices

1. **The server lists what each device sent, by the SHA-256 of the
   conversation's id and the payload.** The list is the `recent_sends` table.
   MLS never makes the same bytes twice, so the same bytes from the same
   device in the same conversation are the same request.
2. **A payload already on the list stores nothing.** The server answers `201`
   with the id the first copy got, and queues nothing. It looks before it
   checks the epoch and the queue cap, because the first copy was taken.
3. **An entry is kept for an hour.** Only a request whose sender still waits
   for the answer needs it, and no such wait is that long. The last commit
   taken is remembered for as long as it is the last, as before, because a
   client keeps a commit without an answer and may send it again much later.
4. **Only a commit or a message sent with its epoch is listed.** The clients
   always send it. Without it, the server knows nothing about the payload.

## Consequences

- The server holds, for an hour, that a device sent something, when, and the
  id it got. The conversation is only in the hash. The entries go with the
  device, and the account export lists them.
- One more row is written with each message, and the sweeper deletes the old
  ones once a minute.
- A repeat that arrives after the sender was removed or signed out is still
  refused, as is any request then.
