# Decision 0021: A device whose group falls behind the server asks to be welcomed again

Date: 2026-11-28
Status: accepted. Decision 0024 replaces the last two consequences: a send
now checks too, in both clients, because the server refuses a message from
an epoch a commit took.

## Context

A device can keep its leaf in a group and still miss one of the group's
commits (#55). For example, a removal takes a member's account off the
server first and then sends one commit per device. When only some of
those commits get through, the account's devices miss the ones that did.
The server removal comes first, so they were no longer recipients. If the
account is added again before anyone removes the leftover leaves, the
devices whose leaves stayed keep them.

Such a device has no way forward:

- every later commit is from a later epoch, so it is held as early and
  then dropped (decision 0019);
- its own commits are refused as stale (decision 0018);
- it refuses nothing, so decision 0020 never starts;
- its leaf looks current to everyone else.

## Choices

1. **`sync` reads the server's epochs before it catches up.** The
   conversation list already carries the epoch after the last commit the
   server took (decision 0018).
2. **A group still behind after the catch-up has missed a commit.** Each
   commit that took an epoch below the epoch read was stored before that
   read. It was queued for every device of the members at that time, and
   the catch-up processed everything queued. So a group still behind
   either was not sent the commit or could not apply it. Nothing will
   bring it forward.
3. **That device asks to be welcomed again.** It does what decision 0020
   choice 2 does: `POST /v1/conversations/{id}/rejoin`, then drops its
   copy of the group. Its leaf is still in the other members' groups, so
   the next member to sync replaces it (decision 0020 choice 4).

## Consequences

- One extra request per `sync`.
- A device that was behind misses what was sent between the commit it
  missed and its new welcome, as in decision 0020.
- Only `sync` checks. A device that never syncs stays behind, and its
  messages reach only devices that still hold its old epoch. Sending does
  not check, so that it does not cost a request each time.
- The web client checks in its sync, and also before it sends: a group
  behind the server's epoch catches up on a fresh connection, and one
  still behind asks to be welcomed again instead of sending.
