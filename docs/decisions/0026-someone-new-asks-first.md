# Decision 0026: Someone new asks before they share a conversation

Date: 2026-12-23
Status: accepted

Changes choice 3 of decision 0007, and settles the part of issue #10 that
0.2.0 deferred (issue #17).

## Context

Any user could create a conversation with any other user in it, or add them to
one. The new member had no say: the conversation appeared in their list under
a name its creator chose, its messages were delivered to their devices, and
blocking worked only afterwards. On a server with open registration that is an
easy way to reach people who did not ask for it.

Two designs were possible. Clients could hide a conversation until its owner
accepts it: the person is a member from the start, so every message reaches
their devices, and declining has to remove their leaves from the group again.
Or the server could hold the add until they accept. The second leaves less to
trust and to undo, so it was chosen.

## Choices

1. **Someone new is asked, and joins only by accepting.** Creating a
   conversation, or adding to one, makes a request for each person the admin
   does not know. Until they accept they are not a member: the server gives
   them no message, no roster, and no invite, and no client makes a leaf for
   their devices or sends them a welcome. Nothing has to be taken back when
   they decline.
2. **Two people know each other when they share a conversation that one of
   them runs.** The other one accepted a request, or redeemed an invite, to
   be in it. Being in a third person's conversation together is not enough:
   neither let the other in. People who know each other are added at once, as
   before. Once they share no such conversation, they are new again.
3. **A request shows who asks and how many members there are**, and not the
   conversation's name. Whoever asks chose that name, and it would be a way
   to send text to anybody. The name shows once the request is accepted.
4. **Declining tells nobody, and the server keeps nothing of it.** The admin
   sees who has been asked and has not answered, and a person who declined is
   no longer among them. The admin can ask again; a block ends that, drops
   the requests the two had waiting, and makes later ones fail with
   `403 blocked`. Other members do not see who has been asked.
5. **Accepting checks again.** A block made since the request refuses it, also
   one between the newcomer and another member. A waiting request holds a place
   toward the member cap, so accepting does not fail for want of room.
6. **The admin can take a request back** the way they remove a member. It is
   recorded as a removal, so an invite the person still holds does not let
   them in.
7. **A redeemed invite answers a request** to the same conversation. The
   invite itself needs no request: whoever redeems it chose to.
8. **The group follows the acceptance.** When someone accepts or redeems an
   invite, the server tells one connected member's device to sync, the
   admin's first. That device adds the newcomer's devices with a commit and
   a welcome (decision 0025). If no member is connected, the next to sync does
   it. The newcomer can read what is sent after that commit.
9. **A new frame, `changed`, says that something changed which no message
   carries.** It holds nothing else. A client that gets it looks at its
   requests and syncs. Each device of a user also gets it when a request to
   them comes, is withdrawn, or is answered on another device. One member
   also gets it when a device or an account in a conversation is gone
   (decision 0013).
10. **Naming someone approves the devices they have then**, whether they join
    at once or are asked. A device they add before they accept waits for the
    asker's approval if the asker's client knew the account already (decision
    0013).
11. **An account can have 100 requests waiting**
    (`THRUM_MAX_WAITING_REQUESTS_PER_ACCOUNT`, `0` is no limit). Past that,
    asking someone new fails with `400 too_many_requests_waiting`. A request
    does not expire.

## Consequences

- What is sent before someone accepts, they never get. The web client does not
  send while nobody else is in the group and says who it is waiting for. The
  CLI sends and prints a note.
- A stranger can still cause a request to appear, with their username in it.
  Registration limits, choice 11, and blocks bound how many.
- The server enforces this, so it holds against other users and not against
  the server's operator. A dishonest server can list anyone as a member, and
  clients would add their devices as they would after an acceptance. That was
  so before (docs/threat-model.md, curious server operator).
- When an account is deleted, a conversation it ran passes to the longest
  member (decision 0010), who then knows everyone in it. Requests the account
  made go with it.
- The account export holds the caller's requests, those to them and those they
  made (format version 2).
