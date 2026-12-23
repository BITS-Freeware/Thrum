# Decision 0027: An admin can start a conversation's group over

Date: 2026-12-23
Status: accepted

Adds the way out that decisions 0020 and 0021 leave open, and changes how
decision 0018 counts epochs.

## Context

A device that can no longer follow its group drops it and asks to be welcomed
again (decisions 0020 and 0021). Some member still in the group has to answer.
When every device has asked, nobody can: each waits for the others, for good.
Two people whose devices both missed a change are enough. The conversation's
members and its name are still on the server, but nobody can send in it again.
The only way on was a new conversation.

## Choices

1. **The admin can restart a conversation.** Their device makes a new MLS
   group for it and adds the devices of the current members, as when it
   created the conversation. The conversation, its members, its name, and
   each device's stored messages stay. The CLI has `thrum restart`, and the
   web client offers it on the group's page when this device has no group.
2. **It takes a person to decide.** No client restarts by itself. A device
   cannot tell that every other one has dropped the group, only that nobody
   has answered yet.
3. **Epochs go on counting.** MLS counts each group's epochs from zero.
   Clients and the server count in steps of 2^32 for each restart, plus the
   epoch of the MLS group. So everything after a restart is later than
   everything before, and the rules for what is behind hold as they are: an
   old message or commit is refused as stale (decisions 0018 and 0024), and a
   device that still holds the old group drops it for the welcome to the new
   one.
4. **The commit for the first epoch after a restart is the restart.** It
   changes no member. The server takes it from the admin only (`403
   not_admin`), and it clears all requests to rejoin, since they were about
   the group before. There is no state in between: if the admin's device stops
   before the server answers, it sends the same commit again at its next
   sync, and if it stops afterwards, its next sync adds the others.
5. **The server takes no epoch from after a restart it does not know**, and
   none that leaves no room before the next one (`400 bad_epoch`).
6. **The new group has its own id**: the conversation's, `#`, and the number
   of restarts. A device joins only the group the server's epoch says is the
   current one, in an epoch the server knows.
7. **Who was in the old group needs no new approval.** The restarting device
   remembers whose devices were in the group it dropped, and trusts those that
   the server still lists under the key it knows. A device it had not seen
   there waits for approval as always (decision 0013).
8. **The conversation says who sent the last commit** (`last_commit_by`), and
   the clients show it to an admin who is about to restart, as the change the
   group stopped at. An admin whose device has no group can remove a member,
   so the new group starts with the members it should have.

## Consequences

- What was sent in the old group and not read before the restart can still
  be read by a device that holds the old group: it takes its queue in order
  and changes groups at the welcome.
- Of two devices of the admin that restart at once, one wins, and the other
  asks it to be let in.
- A restart of a group that others are still in moves them to the new one. It
  costs them nothing but the change.
- If the admin's account is deleted, the next admin can restart (decision
  0010).
- The server learns that a conversation was restarted. It could already make
  every device drop its group by withholding commits.
