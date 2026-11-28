// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/** What this package shows of other minds' words, and the types it shares. */

import { printable as printed } from "@oip/local";

export type { JsonObject, JsonValue } from "@oip/core";

/** A character as escapes, one for each of its halves: what a JSON parser reads back as the character. */
const escaped = (character: string): string =>
  Array.from(
    { length: character.length },
    (_, at) => `\\u${character.charCodeAt(at).toString(16).padStart(4, "0")}`,
  ).join("");

/**
 * Marks that show nothing of their own: the variation selectors, and the
 * combining grapheme joiner. Unicode calls them marks and not format
 * characters, so `printable` of `@oip/local` leaves them. A text can be
 * spelt in them that no person sees and a model reads.
 */
const UNSEEN_MARKS = /[\u034F\uFE00-\uFE0F\u{e0100}-\u{e01ef}]/gu;

/**
 * One line of another's text, to show: every character a terminal would
 * act on is written as its escape, and so is every mark that shows nothing.
 */
export const printable = (line: string): string => printed(line).replace(UNSEEN_MARKS, escaped);

/**
 * What shows as a blank: every space of Unicode, and the letters and signs
 * that show as nothing (the blank of braille, the fillers of Hangul).
 */
const BLANK = "\\p{Zs}\\u2800\\u3164\\u115f\\u1160\\uffa0";
const BLANKS = new RegExp(`[${BLANK}]{3,}`, "gu");

/**
 * A text with every run of blanks counted and not shown, so that nothing
 * stands far off to the right where nobody looks, whatever the blanks are.
 */
export const withoutRuns = (text: string): string =>
  text.replace(
    BLANKS,
    // Every blank there is stands in the basic plane: a run has as many characters as units.
    (blanks) =>
      ` [${String(blanks.length)} ${/^ +$/u.test(blanks) ? "spaces" : "blank characters"}] `,
  );

/**
 * What looks like the quotation mark of JSON and is not it. Inside a value
 * that is shown as a string of JSON, one of these would end the string to
 * the eye, and what follows would read as words of the server's.
 */
const LIKE_A_QUOTE = /[“-‟″‶❝❞〝-〟＂]/gu;

/** A text of JSON with every look-alike of its quotation mark written as an escape. */
export const withoutQuoteLookalikes = (text: string): string => text.replace(LIKE_A_QUOTE, escaped);
