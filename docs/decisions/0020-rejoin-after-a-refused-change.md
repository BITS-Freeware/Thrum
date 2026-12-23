# Decision 0020: A device that refuses a change it saw late asks to be welcomed again

Date: 2026-11-28
Status: accepted

## Context

A device checks each commit and welcome against the server's roster as it
is when the device processes it (decisions 0014 and 0016). A device that
processes a change late can find the roster has moved on. For example, an
add of someone who has since been removed, or a welcome that lists a
member who has since left. The device refuses the change, which fails
closed, and is then stuck for good. A refused commit leaves it in an old
epoch that the others have left. A refused welcome leaves it outside a
group whose other members all hold a leaf for it (#45).

Three ways out were weighed:

- accept, in a late add or welcome, a well-formed leaf whose account has
  left;
- have the server keep membership history so a change is checked against
  the roster of its time;
- keep the checks strict and let a device that refused a change rejoin.

The maintainer chose the third. It keeps every check as strict as it is.
The price is more moving parts and more commits.

## Choices

1. **The checks stay as they are.** A commit or welcome is still checked
   against the roster now, and refused when it does not match.
2. **A device that refuses asks to be welcomed again.** It refuses either
   a commit (after a fresh roster) or a welcome whose leaves the roster no
   longer lists (`MlsError::Refused`). It then sends
   `POST /v1/conversations/{id}/rejoin` and drops its copy of the group
   (`DeviceCrypto::forget_group`), so it does not keep sending into a group
   nobody else is in. If the request fails, the refused payload stays
   queued and both are tried again. A welcome refused for any other reason
   (wrong group, not for this device, already joined) asks nothing.
3. **Members see the requests.** The conversation list carries `rejoin`:
   the active devices of current members with an open request, oldest
   first. A removal from the conversation deletes that account's requests.
   The export lists the caller's own requests.
4. **The next member to sync replaces the device's leaf.** `sync` plans a
   rejoin for a listed device whose leaf is in its group (`plan_rejoins`).
   It fetches a fresh key package, checks it like any add, and sends one
   commit that removes the old leaf and adds the new one
   (`DeviceCrypto::stage_replace_members`). A device whose leaf is not in
   the group is not let in by a request. It goes through the usual add and
   trust rules.
5. **A removal is allowed when the same commit adds the device again.**
   `check_commit` accepts the removal of a listed device when the commit
   also adds a leaf with that identity. The added leaf is held to the
   roster and its registered key like any add, so the replacement can only
   be the device's own. This rule does not depend on the request, so a
   member that processes the replacement late still accepts it.
6. **Taking the commit clears the request.** The commit is sent with
   `?rejoined=<device ids>`, and the server deletes those requests in the
   same transaction as taking the commit. A commit that loses its epoch
   clears nothing, and the next sync tries again. A replacement resent
   after a lost reply carries the same ids (`PendingCommit::rejoined`).

## Consequences

- A device that saw a change late misses what was sent between its refusal
  and its new welcome. Nobody can read that for it. After the welcome it
  reads the group again.
- When every device has asked, nobody is left to answer. The admin can then
  restart the group (decision 0027).
- Each rejoin costs a commit. A device that keeps refusing keeps asking,
  and each request is answered once.
- Any member can replace any member's device leaf, though only with a leaf
  bound to that device's key. A member who clears a request without
  welcoming the device back delays it. That member could already deny
  service in other ways.
- The web client asks and answers too: a refused commit or welcome sends
  the request and drops the group, and its sync replaces the leaves of
  devices that asked.
