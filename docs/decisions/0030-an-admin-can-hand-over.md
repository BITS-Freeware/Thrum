# Decision 0030: An admin can hand a conversation over

Date: 2026-12-27
Status: accepted

Adds what choice 1 of decision 0007 left for later. There is still exactly one
admin.

## Context

Whoever creates a conversation is its admin. Only the deletion of their
account passed the role on, to the member who joined first (decision 0010). An
admin who wanted somebody else to run a conversation, or who was about to stop
using Thrum, had no way to choose who. A conversation whose admin is away for
good cannot remove anyone, let anyone in, or start its group over (decision
0027).

## Choices

1. **The admin names the next one, who has to be a member.** `PUT
   /v1/conversations/{conversation_id}/admin` does it, the CLI has `thrum
   make-admin`, and the web client has a button beside each member on the
   group's page. Somebody who was asked to join and has not answered is not a
   member. Every name that is not one gets the same `400 not_a_member`,
   whether or not such an account exists.
2. **It needs no answer from the new admin.** The role only lets them do
   more, and they can hand it on the same way. Asking them first would add a
   state in between for little gain.
3. **The former admin becomes a member like any other.** They cannot take the
   role back, and the new admin can remove them. So the web client asks for a
   confirmation that says so.
4. **What the former admin left open ends with the role.** The conversation's
   invites stop working, because the new admin cannot see which are out, and
   the former one could go on deciding who comes in. Requests nobody has
   answered are withdrawn, because the people asked would be accepting somebody
   who no longer runs the conversation (decision 0026). Neither counts as a
   removal, so the new admin can ask or invite the same people again. An
   account deletion does the same.
5. **Every change that only the admin may make checks for the admin while it
   holds the conversation.** Before, renaming, adding, removing, and making or
   revoking an invite looked once, before their transaction, which was enough
   while the role never moved. A request of the former admin that is under way
   when the role moves is now refused with `403 not_admin`.
6. **A repeat succeeds.** If the conversation's admin already is the member
   named, any member who asks for it gets the same answer as the first time,
   and nothing changes. An admin who never saw the answer can so ask again.
7. **Those it concerns hear of it at once**: the devices of both admins and of
   the people whose request was withdrawn get a `changed` frame. Other members
   see it when their client next syncs. The web client writes who the admin is
   now into the conversation, also after an account deletion.

## Consequences

- Two people know each other when they share a conversation that one of them
  runs (decision 0026). So the new admin and the members know each other from
  then on, as after an account deletion, and the former admin and the members
  no longer do through this conversation.
- The role is the server's word, as before. MLS does not know it, and a
  dishonest server can name any admin (docs/threat-model.md).
- Several admins at once are still not possible.
