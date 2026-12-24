# Decision 0028: Every transaction locks in one order

Date: 2026-12-24
Status: accepted

## Context

On PostgreSQL, requests that overlap hold row locks until they commit. Two
that take the same locks in a different order can each wait for the other;
PostgreSQL then fails one of them, and its caller gets a server error.
Account deletion locked the account, then its devices, then the
conversations it owned. A commit locks its conversation first and the
devices it is queued for last, and adding, accepting, or removing a member
locks the conversation before it refers to an account. So deleting an account
while others used its conversations could deadlock.

Two more faults had the same source, a row read without holding it:

- A send chose the devices to queue a message for, and one of them could be
  deleted before the message was stored. The sender got a server error, and
  so did anyone whose own account was deleted while a request ran. This
  happened on SQLite too.
- On PostgreSQL, a message could read the epoch while a commit was taking it
  and be stored after that commit, which decision 0024 rules out.

## Choices

1. **One order: conversations by id, then accounts, then devices by id.**
   Every transaction that locks more than one of these follows it. SQLite has
   one writer and needs no order, but its transactions start with a write, so
   that they wait for that writer instead of failing.
2. **A deletion locks everything it touches before it changes anything**: the
   conversations where the account is a member, the owner, asked, removed, or
   the sender of something stored, then the account, then its devices. If the
   account came into another conversation in the meantime, it starts over with
   that one included. It locks the conversations against references as well,
   because it removes those that are left empty.
3. **A send holds the devices it queues for.** A device that is being deleted
   is waited for and left out. A sender whose device was signed out or whose
   user was removed since the request came in is told so, and nothing is
   stored.
4. **A send first holds the conversation, shared with other sends.** A message
   for an epoch so waits for a commit that is taking one, and not for other
   messages.
5. **What went away has a proper answer.** A caller whose own account is gone
   gets `401 invalid_token`, as from the next request on. Naming someone else
   whose account is gone gets the answer for an unknown name.

## Consequences

- Deletions of people who share a conversation run one after another.
- A deletion waits for requests in its conversations that are already
  running, each of which is short.
- A test runs every kind of write, by the account and by the people around
  it, while accounts are deleted, one at a time and two at once. No answer
  may be a server error.
- New code that locks rows has to follow the order. The comment on
  `accounts::lock_account` states it.
