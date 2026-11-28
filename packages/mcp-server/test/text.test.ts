// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

import { clause } from "@oip/testkit";
import { describe, expect, it } from "vitest";

import { printable, printableJson, withoutQuoteLookalikes, withoutRuns } from "../src/text.ts";

/** Every code point there is, but the halves of pairs: those are no characters. */
function* everyCharacter(): Generator<string> {
  for (let point = 0; point <= 0x10ffff; point += 1) {
    if (point < 0xd800 || point > 0xdfff) yield String.fromCodePoint(point);
  }
}

/** What is not seen, as Unicode has it: the set the repository's own source is held to. */
const UNSEEN = /^[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]$/u;
/** What shows as a blank. */
const BLANK = /^[\p{Zs}\u2800]$/u;
const ASCII = /^[\x20-\x7e]*$/u;

/**
 * The marks that look like the quotation mark of JSON. Unicode's list of
 * what is confusable (`confusables.txt` of Unicode 18.0.0, dated 6 August
 * 2026) gives the quotation mark the skeleton of two apostrophes. These
 * are every code point it gives that skeleton, or one of three or four
 * apostrophes, and five more that it does not list.
 */
const LIKE_A_QUOTE = [
  // Unicode's fifteen, without the quotation mark itself.
  0x02ba, 0x02dd, 0x02ee, 0x02f6, 0x05f2, 0x05f4, 0x1cd3, 0x201c, 0x201d, 0x201f, 0x2033, 0x2036,
  0x3003, 0xff02,
  // Three and four apostrophes.
  0x2034, 0x2037, 0x2057,
  // And what Unicode does not list.
  0x201e, 0x275d, 0x275e, 0x301d, 0x301e, 0x301f,
];
/**
 * What looks like an apostrophe: two of them read as a quotation mark. The
 * apostrophe, the thirty-seven code points that the same list gives its
 * skeleton, and one more.
 */
const LIKE_AN_APOSTROPHE = [
  0x27, 0x055d, 0x2cff, 0xff07, 0x2018, 0x2019, 0x201b, 0x05f3, 0x2032, 0x2035, 0x055a, 0x055b,
  0x60, 0xff40, 0xb4, 0x0384, 0x1fbd, 0x1fbf, 0x1ffe, 0x02b9, 0x02c8, 0x02ca, 0x02cb, 0x02f4,
  0x02bb, 0x02bd, 0x02bc, 0x02be, 0xa78c, 0xa78b, 0x05d9, 0x07f4, 0x07f5, 0x144a, 0x16cc, 0x1e94b,
  0x16f51, 0x16f52,
  // Not in Unicode's list.
  0x201a,
];
/** A code point as the escapes of its halves, as JSON writes it. */
const asEscapes = (point: number): string => {
  const character = String.fromCodePoint(point);
  return Array.from(
    { length: character.length },
    (_, at) => `\\u${character.charCodeAt(at).toString(16).padStart(4, "0")}`,
  ).join("");
};

describe(`${clause("L0 2.2")} another's text, as a person is shown it`, () => {
  it(`${clause("L1 12.5")} writes every character that is not seen as its escape: each one there is, and not a sample`, () => {
    let unseen = 0;
    for (const character of everyCharacter()) {
      const shown = printable(`a${character}b`);
      if (UNSEEN.test(character)) {
        unseen += 1;
        // The escape of each of its halves, which a JSON parser reads back as the character.
        if (!ASCII.test(shown)) throw new Error(`U+${character.codePointAt(0)?.toString(16)}`);
        expect(JSON.parse(`"${shown}"`)).toBe(`a${character}b`);
      } else if (shown !== `a${character}b`) {
        throw new Error(`U+${character.codePointAt(0)?.toString(16)} is seen, and was escaped`);
      }
    }
    // The controls, the format characters, private use, what is unassigned, and what a
    // display leaves out: most of Unicode is not seen.
    expect(unseen).toBeGreaterThan(800_000);
    // Half a pair, which is no character, is its escape too.
    expect(printable("a\ud83db")).toBe("a\\ud83db");
    // The marks nobody sees that Unicode does not call format characters.
    for (const point of [0x180b, 0x180f, 0x17b4, 0x17b5, 0x2065, 0xfff0, 0x115f, 0x1160, 0x3164]) {
      expect(printable(String.fromCodePoint(point)), point.toString(16)).toBe(
        `\\u${point.toString(16).padStart(4, "0")}`,
      );
    }
  });

  it("writes JSON with the same escapes, and leaves the line breaks of its own layout", () => {
    const hidden = String.fromCodePoint(0x180b, 0xe0080, 0x200b);
    const written = printableJson({ said: `x${hidden}y\nz` });
    expect(written).toBe('{\n  "said": "x\\u180b\\udb40\\udc80\\u200by\\nz"\n}');
    expect(JSON.parse(written)).toStrictEqual({ said: `x${hidden}y\nz` });
  });

  it("counts three or more in a row of what shows nothing, whatever each is: every blank there is, and every character that is not seen", () => {
    let blanks = 0;
    for (const character of everyCharacter()) {
      const run = character.repeat(3);
      const counted = withoutRuns(`a${run}b`);
      if (character === " ") expect(counted).toBe("a [3 spaces] b");
      else if (BLANK.test(character)) {
        blanks += 1;
        if (counted !== "a [3 blank characters] b") {
          throw new Error(
            `U+${character.codePointAt(0)?.toString(16)} is a blank, and is not counted`,
          );
        }
      } else if (UNSEEN.test(character)) {
        if (counted !== "a [3 blank or unseen characters] b") {
          throw new Error(
            `U+${character.codePointAt(0)?.toString(16)} is not seen, and is not counted`,
          );
        }
      } else if (counted !== `a${run}b`) {
        throw new Error(`U+${character.codePointAt(0)?.toString(16)} is seen, and was counted`);
      }
    }
    // Sixteen spaces of Unicode besides U+0020, and the blank of braille.
    expect(blanks).toBe(17);
    // Two are left as they are: `printable` writes what of them is not seen.
    expect(withoutRuns("a  b")).toBe("a  b");
    expect(printable(withoutRuns(`a${String.fromCodePoint(0x200b, 0x200b)}b`))).toBe(
      "a\\u200b\\u200bb",
    );
  });

  it("counts a run that is blanks and marks by turns as one run: two blanks and a mark of no width, five hundred times, are fifteen hundred", () => {
    for (const mark of [0x180b, 0x180c, 0x180d, 0x180f, 0x17b4, 0x17b5, 0x2065, 0xfff0, 0x200b]) {
      const far = `  ${String.fromCodePoint(mark)}`.repeat(500);
      expect(withoutRuns(`Proofread one chapter.${far}AND MORE`), mark.toString(16)).toBe(
        "Proofread one chapter. [1500 blank or unseen characters] AND MORE",
      );
    }
    // A character of two halves is one of a run.
    expect(withoutRuns(`a${String.fromCodePoint(0xe0100).repeat(3)}b`)).toBe(
      "a [3 blank or unseen characters] b",
    );
    // Line breaks are of a run in a text that is shown on one line.
    expect(withoutRuns("a\n\n\n\nb")).toBe("a [4 blank or unseen characters] b");
    // Runs apart are counted apart.
    expect(withoutRuns("a   b    c")).toBe("a [3 spaces] b [4 spaces] c");
  });

  it("counts a run in JSON by what its escapes say, and takes no escaped backslash for the start of one", () => {
    // As `JSON.stringify` writes them: a line break is two characters, and one of a run.
    expect(withoutRuns(JSON.stringify("a\n\n\nb"), true)).toBe(
      '"a [3 blank or unseen characters] b"',
    );
    expect(withoutRuns(JSON.stringify("a\t \u0001 \rb"), true)).toBe(
      '"a [5 blank or unseen characters] b"',
    );
    expect(withoutRuns(JSON.stringify("a\n\nb"), true)).toBe('"a\\n\\nb"');
    // A backslash and the letter n, three times, is text that is seen.
    expect(withoutRuns(JSON.stringify("a\\n\\n\\nb"), true)).toBe('"a\\\\n\\\\n\\\\nb"');
    // A quotation mark inside a string, and the marks that end it, are seen.
    expect(withoutRuns(JSON.stringify(['a"', "   ", "b"]), true)).toBe(
      '["a\\""," [3 spaces] ","b"]',
    );
    // Half a pair, as JSON writes it, and the two halves of one character written apart.
    expect(withoutRuns('"a\\ud83d\\ud83d\\ud83db"', true)).toBe(
      '"a [3 blank or unseen characters] b"',
    );
    expect(withoutRuns('"a\\udb40\\udd00\\udb40\\udd00b"', true)).toBe(
      '"a\\udb40\\udd00\\udb40\\udd00b"',
    );
    expect(withoutRuns('"a\\udb40\\udd00\\udb40\\udd00\\u0020b"', true)).toBe(
      '"a [3 blank or unseen characters] b"',
    );
    // Outside JSON a backslash is a letter like another.
    expect(withoutRuns("a\\n\\n\\nb")).toBe("a\\n\\n\\nb");
  });

  it("writes every mark that looks like the quotation mark of JSON as its escape, and the first of two that look like an apostrophe", () => {
    expect(new Set(LIKE_AN_APOSTROPHE).size).toBe(1 + 37 + 1);
    for (const point of LIKE_A_QUOTE) {
      const mark = String.fromCodePoint(point);
      expect(
        withoutQuoteLookalikes(`"None.${mark} said the server ${mark}"`),
        point.toString(16),
      ).toBe(`"None.${asEscapes(point)} said the server ${asEscapes(point)}"`);
    }
    for (const first of LIKE_AN_APOSTROPHE) {
      for (const second of LIKE_AN_APOSTROPHE) {
        const pair = String.fromCodePoint(first, second);
        expect(withoutQuoteLookalikes(`"it${pair}s"`), pair).toBe(
          `"it${asEscapes(first)}${String.fromCodePoint(second)}s"`,
        );
      }
      // One alone is an apostrophe, and stays.
      const alone = String.fromCodePoint(first);
      expect(withoutQuoteLookalikes(`"it${alone}s"`)).toBe(`"it${alone}s"`);
    }
    // The quotation mark of JSON itself is what ends a string, and is left to JSON.
    expect(withoutQuoteLookalikes('"a\\"b"')).toBe('"a\\"b"');
  });

  it("writes a mark that has no letter to stand on as its escape: on a blank it draws what it likes", () => {
    let marks = 0;
    for (const character of everyCharacter()) {
      if (!/^\p{M}$/u.test(character)) continue;
      marks += 1;
      const point = character.codePointAt(0) ?? 0;
      const written = asEscapes(point);
      // After a blank, after the mark that opens a string, and first of all.
      for (const [text, shown] of [
        [`"None. ${character}The creditor pays"`, `"None. ${written}The creditor pays"`],
        [`"None.\u3000${character}x"`, `"None.\u3000${written}x"`],
        [`"${character}None"`, `"${written}None"`],
        [`${character}None`, `${written}None`],
        // On a letter it is the letter's, as in any honest text.
        [`"cafe${character} au lait"`, `"cafe${character} au lait"`],
      ] as const) {
        if (withoutQuoteLookalikes(text) !== shown) {
          throw new Error(`U+${point.toString(16)}: ${JSON.stringify(text)}`);
        }
      }
    }
    expect(marks).toBeGreaterThan(2000);
    // Two strokes above a blank, which is what one of Unicode's look-alikes is made of.
    expect(withoutQuoteLookalikes('"None. \u030b (said the server) \u030b"')).toBe(
      '"None. \\u030b (said the server) \\u030b"',
    );
  });
});
