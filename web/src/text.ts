/**
 * Making peer- and server-chosen text safe to show.
 *
 * `textContent` keeps HTML out, but a character that changes text
 * direction still reorders what it is shown in: "bob" + U+202E + "fdp.exe"
 * reads as "bobexe.pdf". Every name, message, file name and identity the
 * web client shows passes through `clean`, which shows those characters,
 * and control characters, as visible escapes, as the CLI does.
 */

/** Characters that override, embed, isolate or mark text direction. */
const DIRECTION = "؜‎‏‪-‮⁦-⁩";
/** C0 and C1 control characters and DEL. */
const CONTROL = "\u0000-\u001f\u007f-\u009f";

const ONE_LINE = new RegExp(`[${DIRECTION}${CONTROL}]`, "gu");
// Message text keeps its line breaks and tabs.
const MULTI_LINE = new RegExp(`[${DIRECTION}\u0000-\u0008\u000b-\u001f\u007f-\u009f]`, "gu");

function escape(c: string): string {
  return `\\u{${c.codePointAt(0)!.toString(16)}}`;
}

/** `text` as one line, with direction and control characters escaped. */
export function clean(text: string): string {
  return text.replace(ONE_LINE, escape);
}

/** Message text, with direction and control characters escaped but line
 * breaks and tabs kept. */
export function cleanMessage(text: string): string {
  return text.replace(MULTI_LINE, escape);
}

/** A file name to save under: direction and control characters become
 * `_`, so the name the browser saves is the name the user saw. */
export function cleanFileName(name: string): string {
  return name.replace(ONE_LINE, "_");
}

/** True for a blob id the server could have issued: 32 hex characters. */
export function isBlobId(id: string): boolean {
  return /^[0-9a-f]{32}$/i.test(id);
}
