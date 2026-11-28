// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/** What this package shows of other minds' words, and the types it shares. */

import { printableJson as printedJson } from "@oip/local";

export type { JsonObject, JsonValue } from "@oip/core";

/** A character as escapes, one for each of its halves: what a JSON parser reads back as the character. */
const escaped = (character: string): string =>
  Array.from(
    { length: character.length },
    (_, at) => `\\u${character.charCodeAt(at).toString(16).padStart(4, "0")}`,
  ).join("");

/**
 * What is not seen, or acts on the text around it: controls, format
 * characters, private-use and unassigned code points, half a pair of
 * surrogates, the line and paragraph separators, and every character a
 * display is told to leave out. Among the last are marks and letters that
 * Unicode does not call format characters: the variation selectors, the
 * fillers of Hangul, the vowel signs of Khmer that show nothing. A text can
 * be spelt in them that no person sees and a model reads.
 *
 * It is the set `@oip/schema` escapes in what it quotes, and the one the
 * repository's own source is held to (`scripts/check-source-text.ts`).
 */
const UNSEEN = "\\p{C}\\p{Zl}\\p{Zp}\\p{Default_Ignorable_Code_Point}";
const EACH_UNSEEN = new RegExp(`[${UNSEEN}]`, "gu");
/** The same, but for the line break: JSON that is laid out has its own between its lines. */
const EACH_UNSEEN_IN_JSON = new RegExp(`(?!\\n)[${UNSEEN}]`, "gu");

/**
 * One line of another's text, to show: every character a terminal would
 * act on, and every one that shows nothing, is written as its escape.
 */
export const printable = (line: string): string => line.replace(EACH_UNSEEN, escaped);

/**
 * A value as JSON to show. It is the same JSON: what a string of it holds
 * that is not seen is written as an escape, which a JSON parser reads back
 * as the same string.
 */
export const printableJson = (value: unknown): string =>
  // Inside JSON these characters occur in strings alone, where an escape is theirs to have.
  printedJson(value).replace(EACH_UNSEEN_IN_JSON, escaped);

/**
 * What shows as a blank: every space of Unicode, and the blank of braille.
 * The fillers of Hangul show as nothing too, and are among what is not
 * seen: a display is told to leave them out.
 */
const BLANK = "\\p{Zs}\\u2800";
const ONLY_SPACES = /^ +$/u;
const ONLY_BLANKS = new RegExp(`^[${BLANK}]+$`, "u");
/** One character that shows nothing where it stands: a blank, or what is not seen. */
const SHOWS_NOTHING = new RegExp(`^[${BLANK}${UNSEEN}]$`, "u");

/** What the short escapes of JSON stand for. */
const SHORT: Readonly<Record<string, string>> = {
  b: "\b",
  f: "\f",
  n: "\n",
  r: "\r",
  t: "\t",
};
const LONG = /^\\u([0-9a-fA-F]{4})/u;

/** What stands for a run: how many characters, and of what kind. */
function counted(run: string): string {
  const many = String(Array.from(run).length);
  if (ONLY_SPACES.test(run)) return ` [${many} spaces] `;
  if (ONLY_BLANKS.test(run)) return ` [${many} blank characters] `;
  return ` [${many} blank or unseen characters] `;
}

/**
 * A text with every run of what shows nothing counted and not shown, so
 * that nothing stands far off to the right where nobody looks. A run is
 * three characters or more, one after another, each a blank of any kind or
 * a character that is not seen: two blanks and a mark of no width, five
 * hundred times over, are one run of fifteen hundred, as fifteen hundred
 * blanks are.
 *
 * It is asked of a text before `printable` is: what is left of the unseen,
 * one or two at a time, is then written as escapes.
 *
 * @param json - Whether the text is JSON, where a character may stand as its
 *   escape. A run is then counted by what the escapes say: a line break is
 *   two characters in JSON, and one of a run.
 */
export function withoutRuns(text: string, json = false): string {
  let out = "";
  // The run that is being read: the characters it stands for, and the text that says them.
  let run = "";
  let said = "";
  const end = (): void => {
    out += Array.from(run).length >= 3 ? counted(run) : said;
    run = "";
    said = "";
  };
  for (let at = 0; at < text.length;) {
    let token: string;
    let meant: string;
    if (json && text[at] === "\\") {
      const long = LONG.exec(text.slice(at, at + 6));
      if (long === null) {
        token = text.slice(at, at + 2);
        meant = SHORT[token.charAt(1)] ?? token.charAt(1);
      } else {
        token = long[0];
        const unit = Number.parseInt(long[1] ?? "", 16);
        meant = String.fromCharCode(unit);
        // Two escapes that are the halves of one character are that character, and count once.
        const next =
          unit >= 0xd800 && unit <= 0xdbff ? LONG.exec(text.slice(at + 6, at + 12)) : null;
        const low = next === null ? 0 : Number.parseInt(next[1] ?? "", 16);
        if (next !== null && low >= 0xdc00 && low <= 0xdfff) {
          token += next[0];
          meant += String.fromCharCode(low);
        }
      }
    } else {
      token = String.fromCodePoint(text.codePointAt(at) ?? 0);
      meant = token;
    }
    at += token.length;
    if (SHOWS_NOTHING.test(meant)) {
      run += meant;
      said += token;
    } else {
      end();
      out += token;
    }
  }
  end();
  return out;
}

/**
 * What looks like the quotation mark of JSON and is not it: the marks that
 * Unicode lists as confusable with it (`confusables.txt`: those whose
 * skeleton is two apostrophes or more), and a few it does not list. Inside
 * a value that is shown as a string of JSON, one of these would end the
 * string to the eye, and what follows would read as words of the server's.
 */
const LIKE_A_QUOTE =
  /[\u02ba\u02dd\u02ee\u02f6\u05f2\u05f4\u1cd3\u201c-\u201f\u2033\u2034\u2036\u2037\u2057\u275d\u275e\u3003\u301d-\u301f\uff02]/gu;
/**
 * What looks like an apostrophe: every character whose skeleton, in
 * Unicode's list, is the apostrophe. Two of them side by side read as a
 * quotation mark, so the first of two is written as an escape.
 */
const LIKE_AN_APOSTROPHE =
  // The two that are combining marks stand first: each is a member of the class by itself.
  "\\u{16f51}\\u{16f52}'`\\u00b4\\u02b9\\u02bb-\\u02be\\u02c8\\u02ca\\u02cb\\u02f4\\u0384\\u055a\\u055b" +
  "\\u055d\\u05d9\\u05f3\\u07f4\\u07f5\\u144a\\u16cc\\u1fbd\\u1fbf\\u1ffe\\u2018-\\u201b\\u2032\\u2035" +
  "\\u2cff\\ua78b\\ua78c\\uff07\\uff40\\u{1e94b}";
const FIRST_OF_TWO = new RegExp(`[${LIKE_AN_APOSTROPHE}](?=[${LIKE_AN_APOSTROPHE}])`, "gu");
/**
 * A combining mark with no letter to stand on: after a blank, after the
 * mark that opens or closes a string, or first of all. On a blank a mark
 * draws what it likes, and two strokes above a blank are a quotation mark.
 */
const MARK_ON_NOTHING = new RegExp(`(?<=^|[${BLANK}\\s"])\\p{M}`, "gu");

/**
 * A text of JSON with every look-alike of its quotation mark written as an
 * escape. The lists are Unicode's, and a courtesy: a font may draw what no
 * list has. What says whose text a line is, is the words it begins with.
 */
export const withoutQuoteLookalikes = (text: string): string =>
  text
    .replace(LIKE_A_QUOTE, escaped)
    .replace(FIRST_OF_TWO, escaped)
    .replace(MARK_ON_NOTHING, escaped);
