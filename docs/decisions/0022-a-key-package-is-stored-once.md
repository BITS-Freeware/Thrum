# Decision 0022: A key package is stored once

Date: 2026-11-28
Status: accepted

## Context

`POST /v1/key-packages` stored every upload as a new row (#57). When the
same request reached the server twice, for example because it was sent
again after its response was lost, the server held two copies of one
one-time package. A fetch hands out one copy and deletes it, so the other
copy could go to a second member.

Two members could then add the device to two conversations with the same
package. The device joins the first. MLS deletes a one-time package's
private key when the device joins with it, so the second welcome cannot
be opened. The other members' groups list the device, so nobody offers it
again, and it cannot read that conversation.

## Choices

1. **The server lists every one-time package a device uploads, by the
   SHA-256 of its content.** The list is the `key_package_uploads` table.
   It keeps an entry after its package is handed out, so that a request
   repeated later is still caught.
2. **An upload already on the list stores nothing.** While the package is
   still stored, the server answers `200` with its id, so the client that
   repeated its request sees it succeed. Once the package has been handed
   out, the server answers `409 key_package_already_used`.
3. **A repeat is checked before the stock cap,** so a repeated upload
   gets the answer above and not `409 key_package_stock_full`.
4. **Last-resort packages are not listed.** A device keeps a last-resort
   package after joining with it (L11), so it is meant to be handed out
   more than once. A new one already replaces the old one.

## Consequences

- One small row per one-time package a device has ever uploaded. Rows go
  when the device's row goes.
- Packages stored before the table existed are not listed. A repeated
  upload of one of those can still store a copy.
- Only a repeated request can get `409 key_package_already_used`, and
  only when a fetch came between the two copies. The package went out
  once, as it should, so the client loses nothing: its next top-up counts
  the stock again.
