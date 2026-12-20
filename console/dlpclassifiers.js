"use strict";

// dlpclassifiers.js — "DLP Custom Identifiers" (Web & Traffic): the operator editor for tenant-specific DLP
// identifiers. Two kinds, in plain language: a *pattern* (regex — e.g. an employee-ID format EMP-123456) or a
// *keyword list* (flag any of a set of exact words/phrases, e.g. internal project codenames). These are detected
// by the DLP scan alongside the built-in identifiers (My Number, credit card, …). NON-SECRET throughout — a
// custom identifier only ever reports its name + a count, never the matched text. Backend:
// GET/POST /admin/dlp-classifiers. The whole set is authored client-side and POSTed atomically. See
// docs/dlp_vision_and_roadmap.md slice C.

// dlpClassifierKindLabel returns the friendly label for a classifier kind.
function dlpClassifierKindLabel(kind) {
  if (kind === "regex") return bl({ en: "Pattern", ja: "パターン" });
  if (kind === "keyword") return bl({ en: "Keyword list", ja: "キーワードの一覧" });
  return kind || "—";
}

// dlpClassifierDefinitionSummary describes a classifier's definition without dumping raw internals.
function dlpClassifierDefinitionSummary(c) {
  if (c.kind === "regex") return c.pattern + (c.case_insensitive ? bl({ en: "  (case-insensitive)", ja: "（大文字と小文字を区別しない）" }) : "");
  if (c.kind === "keyword") { const kws = c.keywords || []; return bl({ en: kws.length + " keywords: ", ja: kws.length + "語：" }) + kws.slice(0, 6).join(", ") + (kws.length > 6 ? " …" : ""); }
  return "—";
}

// ---------------------------------------------------------------------------------------------------------------
// The server's pattern rule, applied in the browser (dlp.CompileClassifier). A pattern is refused when it is longer
// than 512 bytes, when RE2 cannot parse it, when it also matches empty text, when it uses a position assertion
// (^ $ \A \z \b \B) or an unbounded repeat (* + {n,}), or when it can match more than 512 bytes. The form used to
// learn this only on saving, and "Try it" counted matches for patterns that would be refused. A JavaScript RegExp
// accepts patterns RE2 refuses and refuses some RE2 accepts, so this parses RE2's syntax itself (Go's
// regexp/syntax with the Perl flags) and builds the sample's RegExp from what it parsed. The server stays the
// authority: whatever it still refuses is shown in the same words.

function dlpRuneWidth(r) { return r < 0x80 ? 1 : r < 0x800 ? 2 : r < 0x10000 ? 3 : 4; }
function dlpUTF8Length(text) { let n = 0; for (const ch of String(text)) n += dlpRuneWidth(ch.codePointAt(0)); return n; }

// Case-folding orbits that a pair of upper/lower case mappings does not give, or whose members differ in UTF-8
// width (unicode.SimpleFold, listed from Go's tables). Every other letter folds with its case partner only.
const DLP_FOLD_ORBITS = [[0x4B,0x6B,0x212A],[0x53,0x73,0x17F],[0xB5,0x39C,0x3BC],[0xC5,0xE5,0x212B],[0xDF,0x1E9E],
  [0x19B,0xA7DC],[0x1C4,0x1C5,0x1C6],[0x1C7,0x1C8,0x1C9],[0x1CA,0x1CB,0x1CC],[0x1F1,0x1F2,0x1F3],[0x23A,0x2C65],
  [0x23E,0x2C66],[0x23F,0x2C7E],[0x240,0x2C7F],[0x250,0x2C6F],[0x251,0x2C6D],[0x252,0x2C70],[0x25C,0xA7AB],
  [0x261,0xA7AC],[0x264,0xA7CB],[0x265,0xA78D],[0x266,0xA7AA],[0x26A,0xA7AE],[0x26B,0x2C62],[0x26C,0xA7AD],
  [0x271,0x2C6E],[0x27D,0x2C64],[0x282,0xA7C5],[0x287,0xA7B1],[0x29D,0xA7B2],[0x29E,0xA7B0],[0x345,0x399,0x3B9,0x1FBE],
  [0x390,0x1FD3],[0x392,0x3B2,0x3D0],[0x395,0x3B5,0x3F5],[0x398,0x3B8,0x3D1,0x3F4],[0x39A,0x3BA,0x3F0],
  [0x3A0,0x3C0,0x3D6],[0x3A1,0x3C1,0x3F1],[0x3A3,0x3C2,0x3C3],[0x3A6,0x3C6,0x3D5],[0x3A9,0x3C9,0x2126],[0x3B0,0x1FE3],
  [0x412,0x432,0x1C80],[0x414,0x434,0x1C81],[0x41E,0x43E,0x1C82],[0x421,0x441,0x1C83],[0x422,0x442,0x1C84,0x1C85],
  [0x42A,0x44A,0x1C86],[0x462,0x463,0x1C87],[0x1C88,0xA64A,0xA64B],[0x1E60,0x1E61,0x1E9B]];

function dlpCasePartners(r) {
  const ch = String.fromCodePoint(r), out = [];
  for (const [there, back] of [[ch.toLowerCase(), "toUpperCase"], [ch.toUpperCase(), "toLowerCase"]]) {
    const p = Array.from(there);
    if (p.length === 1 && p[0] !== ch && p[0][back]() === ch) out.push(p[0].codePointAt(0));
  }
  return out;
}
function dlpFoldOrbit(r) { return DLP_FOLD_ORBITS.find((o) => o.includes(r)) || [r, ...dlpCasePartners(r)]; }

function dlpNormalizeRanges(ranges) {
  const out = [];
  for (const r of ranges.map((x) => [x[0], x[1]]).sort((a, b) => a[0] - b[0] || b[1] - a[1])) {
    const last = out[out.length - 1];
    if (last && r[0] <= last[1] + 1) last[1] = Math.max(last[1], r[1]); else out.push(r);
  }
  return out;
}
function dlpNegateRanges(ranges) {
  const out = []; let next = 0;
  for (const [lo, hi] of ranges) { if (lo > next) out.push([next, lo - 1]); next = hi + 1; }
  if (next <= 0x10FFFF) out.push([next, 0x10FFFF]);
  return out;
}
// Adds what case-insensitive matching adds to a class. The orbits make the width exact; case partners are added for
// ranges small enough to walk, which is what the sample needs.
function dlpFoldRanges(ranges) {
  const extra = [];
  for (const [lo, hi] of ranges) {
    for (const o of DLP_FOLD_ORBITS) if (o.some((x) => x >= lo && x <= hi)) o.forEach((x) => extra.push([x, x]));
    if (hi - lo <= 2048) for (let r = lo; r <= hi; r++) dlpCasePartners(r).forEach((x) => extra.push([x, x]));
  }
  return dlpNormalizeRanges(ranges.concat(extra));
}

const DLP_PERL_CLASSES = { d: [[0x30, 0x39]], s: [[0x9, 0xA], [0xC, 0xD], [0x20, 0x20]], w: [[0x30, 0x39], [0x41, 0x5A], [0x5F, 0x5F], [0x61, 0x7A]] };
const DLP_POSIX_CLASSES = { alnum: [[0x30, 0x39], [0x41, 0x5A], [0x61, 0x7A]], alpha: [[0x41, 0x5A], [0x61, 0x7A]], ascii: [[0, 0x7F]],
  blank: [[0x9, 0x9], [0x20, 0x20]], cntrl: [[0, 0x1F], [0x7F, 0x7F]], digit: [[0x30, 0x39]], graph: [[0x21, 0x7E]], lower: [[0x61, 0x7A]],
  print: [[0x20, 0x7E]], punct: [[0x21, 0x2F], [0x3A, 0x40], [0x5B, 0x60], [0x7B, 0x7E]], space: [[0x9, 0xD], [0x20, 0x20]],
  upper: [[0x41, 0x5A]], word: [[0x30, 0x39], [0x41, 0x5A], [0x5F, 0x5F], [0x61, 0x7A]], xdigit: [[0x30, 0x39], [0x41, 0x46], [0x61, 0x66]] };

// A \p{...} name as RE2 looks it up (regexp/syntax unicodeTable): Any, Assigned, ASCII and LC, then a general
// category or a script, spelled loosely. The browser's own tables stand in for Go's.
function dlpUnicodeClass(name) {
  const canon = name.replace(/[_\- ]/g, "").replace(/^(.)(.*)$/, (_, a, b) => a.toUpperCase() + b.toLowerCase());
  if (canon === "Any") return { ranges: [[0, 0x10FFFF]] };
  if (canon === "Ascii") return { ranges: [[0, 0x7F]] };
  if (canon === "Assigned") return { js: "Assigned" };
  if (canon === "Lc") return { js: "gc=LC" };
  for (const n of [name, canon, name.replace(/[\- ]/g, "_")]) {
    for (const prefix of ["gc=", "sc="]) {
      if (!n) continue;
      try { new RegExp("\\p{" + prefix + n + "}", "u"); return { js: prefix + n }; } catch (_) { /* not this spelling */ }
    }
  }
  return null;
}

function dlpRE2Parse(source, caseInsensitive) {
  const s = Array.from(String(source));
  let i = 0;
  const fail = (kind, text) => { throw { dlpPattern: kind, text: text || "" }; };
  const hex = (c) => typeof c === "string" && /^[0-9A-Fa-f]$/.test(c);
  const octal = (c) => typeof c === "string" && c >= "0" && c <= "7";

  function escapeRune() {
    const start = i++;
    if (i >= s.length) fail("trailing");
    const c = s[i++], code = c.codePointAt(0);
    const bad = () => fail("escape", s.slice(start, i).join(""));
    if (code < 0x80 && !/[0-9A-Za-z]/.test(c)) return code;
    if (c >= "1" && c <= "7" && !octal(s[i])) bad(); // \1 is a backreference: RE2 has none
    if (c >= "0" && c <= "7") {
      let r = code - 0x30;
      for (let k = 1; k < 3 && octal(s[i]); k++) r = r * 8 + s[i++].codePointAt(0) - 0x30;
      return r;
    }
    if (c === "x") {
      if (i >= s.length) bad();
      const h = s[i++];
      if (h === "{") {
        let r = 0, digits = 0;
        for (;;) {
          if (i >= s.length) bad();
          const d = s[i++];
          if (d === "}") break;
          if (!hex(d)) bad();
          r = r * 16 + parseInt(d, 16);
          if (r > 0x10FFFF) bad();
          digits++;
        }
        if (!digits) bad();
        return r;
      }
      const l = s[i++];
      if (!hex(h) || !hex(l)) bad();
      return parseInt(h + l, 16);
    }
    const control = { a: 7, f: 12, n: 10, r: 13, t: 9, v: 11 }[c];
    if (control === undefined) bad();
    return control;
  }
  function unicodeItem() {
    const start = i;
    let negated = s[i + 1] === "P", name = "";
    i += 2;
    if (s[i] !== "{") { if (i < s.length) name = s[i++]; }
    else {
      const end = s.indexOf("}", i);
      if (end < 0) fail("class-name", s.slice(start).join(""));
      name = s.slice(i + 1, end).join(""); i = end + 1;
    }
    const seq = s.slice(start, i).join("");
    if (name.startsWith("^")) { negated = !negated; name = name.slice(1); }
    const found = dlpUnicodeClass(name);
    if (!found) fail("class-name", seq);
    return { ...found, neg: negated };
  }
  function perlItem() { const c = s[i + 1]; i += 2; return { ranges: DLP_PERL_CLASSES[c.toLowerCase()], neg: c !== c.toLowerCase() }; }
  function classNode(items, negated, fold) {
    let ranges = [];
    const props = [];
    for (const it of items) {
      if (it.js) { props.push({ js: it.js, neg: it.neg }); continue; }
      let r = dlpNormalizeRanges(it.ranges);
      if (fold) r = dlpFoldRanges(r);
      if (it.neg) r = dlpNegateRanges(r);
      ranges = ranges.concat(r);
    }
    ranges = dlpNormalizeRanges(ranges);
    if (negated && !props.length) return { t: "cls", ranges: dlpNegateRanges(ranges), props, neg: false, fold: !!fold };
    return { t: "cls", ranges, props, neg: negated, fold: !!fold };
  }
  function parseClass(f) {
    i++;
    let negated = false;
    if (s[i] === "^") { negated = true; i++; }
    const items = [];
    let first = true;
    while (i >= s.length || s[i] !== "]" || first) {
      first = false;
      if (s[i] === "[" && s[i + 1] === ":" && s.length - i > 2) {
        const rest = s.slice(i + 2).join(""), close = rest.indexOf(":]");
        if (close >= 0) {
          const inner = rest.slice(0, close), name = "[:" + inner + ":]";
          const g = DLP_POSIX_CLASSES[inner.replace(/^\^/, "")];
          if (!g) fail("class-name", name);
          items.push({ ranges: g, neg: inner.startsWith("^") });
          i += Array.from(name).length;
          continue;
        }
      }
      if (s[i] === "\\" && (s[i + 1] === "p" || s[i + 1] === "P")) { items.push(unicodeItem()); continue; }
      if (s[i] === "\\" && typeof s[i + 1] === "string" && "dDsSwW".includes(s[i + 1])) { items.push(perlItem()); continue; }
      const from = i;
      const lo = classChar();
      let hi = lo;
      if (s[i] === "-" && i + 1 < s.length && s[i + 1] !== "]") {
        i++;
        hi = classChar();
        if (hi < lo) fail("range", s.slice(from, i).join(""));
      }
      items.push({ ranges: [[lo, hi]] });
    }
    i++;
    return classNode(items, negated, f.i);
  }
  function classChar() {
    if (i >= s.length) fail("bracket");
    if (s[i] === "\\") return escapeRune();
    return s[i++].codePointAt(0);
  }
  function readRepeat() {
    let k = i + 1;
    const num = () => {
      if (!(s[k] >= "0" && s[k] <= "9") || (s[k] === "0" && s[k + 1] >= "0" && s[k + 1] <= "9")) return null;
      const from = k;
      while (s[k] >= "0" && s[k] <= "9") k++;
      return Number(s.slice(from, k).join(""));
    };
    const min = num();
    if (min === null) return null;
    let max = min;
    if (s[k] === ",") {
      k++;
      if (s[k] === "}") max = -1;
      else if ((max = num()) === null) return null;
    }
    if (s[k] !== "}") return null;
    return { min, max, end: k + 1 };
  }
  function parseConcat(f) {
    const items = [];
    let lastRepeat = "";
    while (i < s.length && s[i] !== "|" && s[i] !== ")") {
      const start = i, c = s[i];
      let repeat = "", rep = null;
      if (c === "*" || c === "+" || c === "?") {
        i++;
        rep = { min: c === "+" ? 1 : 0, max: c === "?" ? 1 : -1 };
      } else if (c === "{" && (rep = readRepeat())) {
        i = rep.end;
        if (rep.min > 1000 || rep.max > 1000 || (rep.max >= 0 && rep.min > rep.max)) fail("repeat-size", s.slice(start, i).join(""));
      }
      if (rep) {
        const lazy = s[i] === "?";
        if (lazy) i++;
        repeat = s.slice(start, i).join("");
        if (lastRepeat) fail("repeat-nested", lastRepeat + repeat);
        if (!items.length) fail("repeat-arg", repeat);
        const node = { t: "rep", min: rep.min, max: rep.max, brace: c === "{", lazy: lazy !== !!f.U, sub: items.pop() };
        if (node.brace && (node.min >= 2 || node.max >= 2) && !dlpRE2RepeatIsValid(node, 1000)) fail("repeat-total", repeat);
        items.push(node);
      } else if (c === "(") {
        if (s[i + 1] === "?") {
          const named = (s.length - i > 4 && s[i + 2] === "P" && s[i + 3] === "<") ? 4 : (s.length - i > 3 && s[i + 2] === "<") ? 3 : 0;
          if (named) {
            const end = s.indexOf(">", i);
            if (end < 0) fail("group", s.slice(i).join(""));
            if (!/^[A-Za-z0-9_]+$/.test(s.slice(i + named, end).join(""))) fail("group", s.slice(i, end + 1).join(""));
            i = end + 1;
            items.push(closeGroup(f));
          } else {
            let k = i + 2, sign = 1, saw = false, done = false;
            const next = { ...f };
            while (k < s.length && !done) {
              const ch = s[k++];
              if (ch === "i" || ch === "m" || ch === "s" || ch === "U") { next[ch] = sign > 0; saw = true; }
              else if (ch === "-" && sign > 0) { sign = -1; saw = false; }
              else if ((ch === ":" || ch === ")") && (sign > 0 || saw)) {
                done = true;
                i = k;
                if (ch === ":") items.push(closeGroup(next)); else Object.assign(f, next);
              } else break;
            }
            if (!done) fail("group", s.slice(i, k).join(""));
          }
        } else {
          i++;
          items.push(closeGroup(f));
        }
      } else if (c === "[") {
        items.push(parseClass(f));
      } else if (c === ".") {
        i++; items.push({ t: "any", nl: !!f.s });
      } else if (c === "^" || c === "$") {
        i++; items.push({ t: "anchor", text: c });
      } else if (c === "\\") {
        const n = s[i + 1];
        if (n === undefined) fail("trailing");
        if (n === "A" || n === "b" || n === "B" || n === "z") { i += 2; items.push({ t: "anchor", text: "\\" + n }); }
        else if (n === "C") fail("escape", "\\C");
        else if (n === "Q") {
          i += 2;
          while (i < s.length && !(s[i] === "\\" && s[i + 1] === "E")) items.push({ t: "lit", r: s[i++].codePointAt(0), fold: !!f.i });
          if (i < s.length) i += 2;
        } else if (n === "p" || n === "P") items.push(classNode([unicodeItem()], false, f.i));
        else if ("dDsSwW".includes(n)) items.push(classNode([perlItem()], false, f.i));
        else items.push({ t: "lit", r: escapeRune(), fold: !!f.i });
      } else {
        i++; items.push({ t: "lit", r: c.codePointAt(0), fold: !!f.i });
      }
      lastRepeat = repeat;
    }
    return items.length === 1 ? items[0] : items.length ? { t: "cat", subs: items } : { t: "empty" };
  }
  // (?i) inside a group lasts to the end of that group, across its alternatives.
  function parseAlternation(flags) {
    const f = { ...flags }, alts = [parseConcat(f)];
    while (s[i] === "|") { i++; alts.push(parseConcat(f)); }
    return alts.length === 1 ? alts[0] : { t: "alt", subs: alts };
  }
  function closeGroup(flags) {
    const sub = parseAlternation(flags);
    if (s[i] !== ")") fail("paren-open");
    i++;
    return { t: "group", sub };
  }
  const tree = parseAlternation({ i: !!caseInsensitive, m: false, s: false, U: false });
  if (i < s.length) fail("paren-close");
  return tree;
}

// RE2 refuses {n,m} repeats nested so deeply that their counts multiply past 1000 (regexp/syntax repeatIsValid).
function dlpRE2RepeatIsValid(n, limit) {
  if (n.t === "rep" && n.brace) {
    let m = n.max;
    if (m === 0) return true;
    if (m < 0) m = n.min;
    if (m > limit) return false;
    if (m > 0) limit = Math.floor(limit / m);
  }
  return (n.sub ? [n.sub] : n.subs || []).every((x) => dlpRE2RepeatIsValid(x, limit));
}

// Whether the pattern matches empty text (regexp.FindStringIndex("") on the server).
function dlpRE2Nullable(n) {
  switch (n.t) {
    case "empty": return true;
    case "anchor": return n.text !== "\\b";
    case "group": return dlpRE2Nullable(n.sub);
    case "rep": return n.min === 0 || dlpRE2Nullable(n.sub);
    case "cat": return n.subs.every(dlpRE2Nullable);
    case "alt": return n.subs.some(dlpRE2Nullable);
    default: return false;
  }
}

// The longest match in UTF-8 bytes, capped at 513 (maximumRegexMatchBytes on the server, in the same order).
function dlpRE2Width(n) {
  const fail = (kind) => { throw { dlpPattern: kind }; };
  const surrogate = (r) => r >= 0xD800 && r <= 0xDFFF; // not text: Go's utf8.RuneLen is -1
  switch (n.t) {
    case "empty": return 0;
    case "lit":
      if (surrogate(n.r)) fail("surrogate");
      return n.fold ? Math.max(...dlpFoldOrbit(n.r).map(dlpRuneWidth)) : dlpRuneWidth(n.r);
    case "cls": {
      if (n.props.length) return 4;
      let w = 0, odd = false;
      for (const [, hi] of n.ranges) { if (surrogate(hi)) odd = true; else w = Math.max(w, dlpRuneWidth(hi)); }
      if (!w) fail(odd ? "surrogate" : "class-empty");
      return w;
    }
    case "any": return 4;
    case "anchor": return fail("anchor");
    case "group": return dlpRE2Width(n.sub);
    case "rep": {
      if (n.max < 0) fail("unbounded");
      const w = dlpRE2Width(n.sub);
      return w === 0 || n.max === 0 ? 0 : Math.min(w * n.max, 513);
    }
    case "cat": { let w = 0; for (const x of n.subs) w = Math.min(w + dlpRE2Width(x), 513); return w; }
    case "alt": { let w = 0; for (const x of n.subs) w = Math.max(w, dlpRE2Width(x)); return w; }
  }
  return 0;
}

// The parsed pattern as a JavaScript RegExp source (flag "u"), for counting matches in the sample.
function dlpRE2ToJS(n) {
  const esc = (r) => "\\u{" + r.toString(16) + "}";
  const set = (ranges, props, negated) => "[" + (negated ? "^" : "") + ranges.map(([a, b]) => (a === b ? esc(a) : esc(a) + "-" + esc(b))).join("") +
    props.map((p) => (p.neg ? "\\P{" : "\\p{") + p.js + "}").join("") + "]";
  switch (n.t) {
    case "empty": return "(?:)";
    case "lit": { const o = n.fold ? dlpFoldOrbit(n.r) : [n.r]; return o.length > 1 ? set(dlpNormalizeRanges(o.map((x) => [x, x])), [], false) : esc(n.r); }
    case "cls": return set(n.ranges, n.props, n.neg);
    case "any": return n.nl ? "[\\u{0}-\\u{10ffff}]" : "[^\\n]";
    case "anchor": return { "^": "^", "$": "$", "\\A": "^", "\\z": "$", "\\b": "\\b", "\\B": "\\B" }[n.text];
    case "group": return "(?:" + dlpRE2ToJS(n.sub) + ")";
    case "rep": return "(?:" + dlpRE2ToJS(n.sub) + "){" + n.min + "," + (n.max < 0 ? "" : n.max) + "}" + (n.lazy ? "?" : "");
    case "cat": return n.subs.map(dlpRE2ToJS).join("");
    case "alt": return "(?:" + n.subs.map(dlpRE2ToJS).join("|") + ")";
  }
  return "";
}

function dlpPatternMessage(kind, text) {
  const q = (x) => ({ en: "\"" + x + "\"", ja: "「" + x + "」" });
  const syntax = (en, ja) => bl({ en: "Not a valid pattern: " + en, ja: "正規表現の書き方に誤りがあります。" + ja });
  switch (kind) {
    case "required": return bl({ en: "A pattern is required.", ja: "パターンを入力してください。" });
    case "long": return bl({ en: "The pattern is too long: at most 512 bytes (512 ASCII characters).", ja: "パターンが長すぎます。512バイト（半角で512文字）までにしてください。" });
    case "empty": return bl({ en: "This pattern also matches empty text, so it would match everywhere. Make it require at least one character.", ja: "このパターンは空の文字列にも一致するため、どこにでも一致してしまいます。1文字以上に一致するパターンにしてください。" });
    case "anchor": return bl({ en: "Position markers (^, $, \\A, \\z, \\b, \\B) cannot be used.", ja: "位置を表す記号（^、$、\\A、\\z、\\b、\\B）は使えません。" });
    case "unbounded": return bl({ en: "Every repeat needs an upper limit: write {1,20} rather than +, * or {1,}.", ja: "繰り返しには上限が必要です。+、*、{1,} ではなく、{1,20} のように上限を書いてください。" });
    case "wide": return bl({ en: "This pattern can match more than 512 bytes. Lower the repeat counts.", ja: "このパターンは、512バイトより長い文字列に一致することがあります。繰り返しの回数を減らしてください。" });
    case "paren-open": return syntax("a \"(\" is not closed.", "「(」が閉じていません。");
    case "paren-close": return syntax("a \")\" has no \"(\".", "「)」に対応する「(」がありません。");
    case "bracket": return syntax("a \"[\" is not closed.", "「[」が閉じていません。");
    case "repeat-arg": return syntax(q(text).en + " has nothing before it to repeat.", q(text).ja + "の前に、繰り返す文字がありません。");
    case "repeat-nested": return syntax(q(text).en + " repeats a repeat; write a single repeat.", q(text).ja + "のように、繰り返しの記号は続けて書けません。");
    case "repeat-size": return syntax(q(text).en + ": a count is over 1000, or the first number is larger than the second.", q(text).ja + "は、回数が1000を超えているか、前の数が後ろの数より大きくなっています。");
    case "repeat-total": return syntax("repeats inside repeats multiply to more than 1000 at " + q(text).en + ".", "入れ子になった繰り返しの回数を掛け合わせると、" + q(text).ja + "で1000を超えます。");
    case "range": return syntax(q(text).en + ": the range runs backwards.", q(text).ja + "は、範囲の始まりと終わりが逆です。");
    case "escape": return syntax(q(text).en + " cannot be used.", q(text).ja + "は使えません。");
    case "trailing": return syntax("it ends with \"\\\".", "パターンが「\\」で終わっています。");
    case "group": return syntax(q(text).en + " is not a group RE2 supports.", q(text).ja + "という書き方は使えません。");
    case "class-name": return syntax(q(text).en + " is not a known character class.", q(text).ja + "という文字の種類はありません。");
    case "class-empty": return syntax("a character class matches no character.", "どの文字にも一致しない「[…]」があります。");
    case "surrogate": return syntax("it names a surrogate code point (U+D800–U+DFFF), which is not a character.", "U+D800〜U+DFFF は文字ではないため、使えません。");
  }
  return syntax("RE2 cannot read it.", "");
}

// dlpPatternCheck: the server's verdict on a pattern, and, when it is accepted, a RegExp for the sample (null when
// the browser cannot run it).
function dlpPatternCheck(pattern, caseInsensitive) {
  const refused = (kind, text) => ({ problem: dlpPatternMessage(kind, text), regex: null });
  if (!String(pattern).trim()) return refused("required");
  if (dlpUTF8Length(pattern) > 512) return refused("long");
  let tree, width;
  try {
    tree = dlpRE2Parse(pattern, caseInsensitive);
    if (dlpRE2Nullable(tree)) return refused("empty");
    width = dlpRE2Width(tree);
  } catch (e) {
    if (e && e.dlpPattern) return refused(e.dlpPattern, e.text);
    throw e;
  }
  if (width > 512) return refused("wide");
  // A \p{...} class under case-insensitivity also matches the other case of its letters, and \P{...} excludes them;
  // the "v" flag gives that when the whole pattern ignores case. Otherwise the class is tried as written.
  const atoms = [];
  (function walk(n) { if (n.t === "lit" || n.t === "cls") atoms.push(n); (n.sub ? [n.sub] : n.subs || []).forEach(walk); })(tree);
  const flags = atoms.some((n) => n.props && n.props.length) && atoms.every((n) => n.fold) ? ["giv", "gu"] : ["gu"];
  const source = dlpRE2ToJS(tree);
  let regex = null;
  for (const f of flags) {
    try { regex = new RegExp(source, f); break; } catch (_) { /* the server decides; the sample may not be tried here */ }
  }
  return { problem: "", regex };
}

// The keyword rule of dlp.CompileClassifier: duplicates are ignored, each keyword is at most 128 bytes, and there
// are at most 256 different ones.
function dlpKeywordProblem(text) {
  const seen = new Set(), lines = String(text).split("\n");
  for (let k = 0; k < lines.length; k++) {
    const kw = lines[k].trim();
    if (!kw || seen.has(kw)) continue;
    if (dlpUTF8Length(kw) > 128) return bl({ en: "Line " + (k + 1) + ": a keyword can be at most 128 bytes (128 ASCII characters).", ja: (k + 1) + "行目のキーワードが長すぎます。1つ128バイト（半角で128文字）までです。" });
    seen.add(kw);
    if (seen.size > 256) return bl({ en: "Up to 256 different keywords.", ja: "キーワードは256件までです。" });
  }
  return seen.size ? "" : bl({ en: "Add at least one keyword.", ja: "キーワードを1つ以上入力してください。" });
}

// What the server's refusal of a set of identifiers says, in the words the form uses for the same rule.
function dlpClassifierRefusalReason(raw) {
  const rules = [
    [/matches the empty string/, () => dlpPatternMessage("empty")], [/unbounded repetition/, () => dlpPatternMessage("unbounded")],
    [/position anchors/, () => dlpPatternMessage("anchor")], [/can match more than/, () => dlpPatternMessage("wide")],
    [/pattern exceeds/, () => dlpPatternMessage("long")], [/error parsing regexp|unsupported regex syntax|invalid Unicode/, () => dlpPatternMessage("")],
    [/reserved built-in identifier/, dlpLibraryReservedError], [/must be 2–40/, dlpLibraryNameError],
    [/keyword .* exceeds \d+ chars/, () => bl({ en: "A keyword can be at most 128 bytes (128 ASCII characters).", ja: "キーワードは1つ128バイト（半角で128文字）までです。" })],
    [/exceeds \d+ entries/, () => bl({ en: "Up to 256 different keywords.", ja: "キーワードは256件までです。" })],
    [/no non-empty keywords/, () => bl({ en: "Add at least one keyword.", ja: "キーワードを1つ以上入力してください。" })],
    [/duplicate classifier name/, () => bl({ en: "An identifier with this name already exists.", ja: "同じ名前の識別子がすでにあります。" })],
    [/too many classifiers/, () => bl({ en: "Up to 64 custom identifiers can be defined.", ja: "カスタム識別子は64件までです。" })],
  ];
  const hit = rules.find(([re]) => re.test(raw));
  return hit ? hit[1]() : "";
}

async function renderDLPClassifiersView(content, opts) {
  content.innerHTML = "";
  if (!(opts && opts.embedded)) content.appendChild(el("div", { class: "ui-view-head" }, el("div", {}, [
    el("h2", { class: "ui-view-title", text: bl({ en: "DLP Custom Identifiers", ja: "カスタム識別子" }) }),
    el("p", { class: "ui-view-desc", text: bl({
      en: "Teach DLP to recognize your own sensitive data — an ID format, a contract-number shape, or a list of internal codenames. These are detected alongside the built-in identifiers, and only ever reported by name and count (never the matched text).",
      ja: "会社独自の機密データ（ID の書式、契約番号の形式、社内のコードネームの一覧など）を、DLP で検出できるように登録します。組み込みの識別子と同じように検出され、報告されるのは名前と件数だけです。一致した文字列は報告されません。",
    }) }),
  ])));
  const section = el("div", {});
  content.appendChild(section);

  let _specs = []; // the current authored set (source of truth for the atomic POST)

  const library = dlpLibraryView(content, section, "classifiers", "/admin/dlp-classifiers", rows => { _specs = rows; render(); });
  async function load() { return library.load(); }

  // save POSTs the whole set atomically; on a 400 (a bad classifier) it surfaces the server message and keeps the
  // editor open so nothing is half-applied.
  async function save(nextSpecs, okMsg, stamp, verb) {
    const rows = await library.write("POST", "/admin/dlp-classifiers", {classifiers:nextSpecs}, stamp,
      actual => dlpLibrarySameClassifiers(actual, nextSpecs), { verb, explain: dlpClassifierRefusalReason });
    if (!library.current()) return;
    _specs = rows;
    uiToast(okMsg || bl({ en: "Saved", ja: "保存しました。" }), "ok");
    render();
  }

  function render() {
    section.innerHTML = "";
    const canWrite = dlpCanWrite();
    section.appendChild(el("div", { class: "ui-toolbar" }, [
      canWrite ? el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "+ Add identifier", ja: "+ 識別子を追加" }), onClick: () => openEditor(null) }) : null,
      el("span", { class: "ui-view-desc", text: bl({ en: _specs.length + " / 64 defined", ja: _specs.length + "件（最大64件）" }) }),
    ]));
    if (!_specs.length) {
      section.appendChild(emptyBox(canWrite ? bl({
        en: "No custom identifiers yet. Add one to detect a pattern (like an employee-ID format) or a keyword list specific to your tenant.",
        ja: "カスタム識別子はまだありません。社員番号の書式のようなパターンや、会社独自のキーワードの一覧を追加すると、検出できるようになります。",
      }) : bl({ en: "No custom identifiers yet.", ja: "カスタム識別子はまだありません。" })));
      return;
    }
    section.appendChild(simpleTable(
      [bl({ en: "Name", ja: "名前" }), bl({ en: "Kind", ja: "種類" }), bl({ en: "Definition", ja: "定義" }), bl({ en: "Description", ja: "説明" })].concat(canWrite ? [""] : []),
      _specs.map((c, i) => [
        el("code", { text: c.name }),
        uiBadge(dlpClassifierKindLabel(c.kind), c.kind === "regex" ? "warn" : "off"),
        el("span", { class: "ui-view-desc", text: dlpClassifierDefinitionSummary(c) }),
        el("span", { class: "ui-view-desc", text: c.description || "—" }),
      ].concat(canWrite ? [el("div", { class: "ui-row-actions" }, [
        el("button", { class: "ui-btn ui-btn-sm", text: bl({ en: "Edit", ja: "編集" }), onClick: () => openEditor(i) }),
        el("button", { class: "ui-btn ui-btn-sm ui-btn-danger", text: bl({ en: "Delete", ja: "削除" }), onClick: () => remove(i) }),
      ])] : []))
    ));
  }

  async function remove(i) {
    const c = _specs[i], stamp = library.stamp();
    const ok = await uiConfirm({
      title: bl({ en: "Delete identifier?", ja: "識別子を削除しますか？" }),
      body: bl({ en: 'Deletes "' + c.name + '". An identifier that a DLP policy uses cannot be deleted.', ja: '「' + c.name + '」を削除します。DLP ポリシーが使っている識別子は削除できません。' }),
      confirmLabel: bl({ en: "Delete", ja: "削除" }), danger: true,
    });
    if (!ok) return;
    const next = _specs.filter((_, idx) => idx !== i);
    try { await save(next, bl({ en: "Identifier deleted", ja: "識別子を削除しました。" }), stamp, "delete"); }
    catch (e) { if (library.current()) uiToast(String(e.message || e), "err"); }
  }

  // openEditor(index|null): add (null) or edit an existing classifier. Builds the whole next-set on save and POSTs.
  function openEditor(index) {
    const stamp = library.stamp();
    const editing = index != null ? _specs[index] : null;
    const nameF = uiField({
      name: "name", label: bl({ en: "Name", ja: "名前" }), required: true, value: editing ? editing.name : "",
      placeholder: bl({ en: "employee_id", ja: "社員番号" }),
      hint: dlpLibraryNameHint({ en: "employee_id", ja: "社員番号" }) + bl({ en: " This is the label shown in findings — never a secret.", ja: "検出結果に表示される名前なので、秘密情報は入れないでください。" }),
      validate: (v) => dlpLibraryNameProblem(v),
    });
    const descF = uiField({ name: "description", label: bl({ en: "Description (optional)", ja: "説明（任意）" }), value: editing ? (editing.description || "") : "", placeholder: bl({ en: "What this detects and why", ja: "何を、なぜ検出するか" }) });
    const kindF = uiField({
      name: "kind", label: bl({ en: "How should it match?", ja: "検出の方法" }), type: "select",
      value: editing ? editing.kind : "regex",
      options: [
        { value: "regex", label: bl({ en: "A pattern (e.g. EMP-123456)", ja: "パターン（例：EMP-123456）" }) },
        { value: "keyword", label: bl({ en: "A keyword list (exact words/phrases)", ja: "キーワードの一覧（決まった語句）" }) },
      ],
    });
    // Regex fields.
    const patternF = uiField({
      name: "pattern", label: bl({ en: "Pattern", ja: "パターン" }), type: "textarea", value: editing && editing.kind === "regex" ? editing.pattern : "",
      placeholder: "EMP-[0-9]{6}",
      hint: bl({ en: "A regular expression (RE2). Example: EMP-[0-9]{6} matches EMP- followed by six digits.", ja: "正規表現（RE2）で入力します。例：EMP-[0-9]{6} は、EMP- のあとに6桁の数字が続く文字列に一致します。" }),
    });
    const ciF = uiField({ name: "ci", label: bl({ en: "Ignore upper/lowercase", ja: "大文字と小文字を区別しない" }), type: "checkbox", value: editing ? !!editing.case_insensitive : false });
    // Keyword fields.
    const keywordsF = uiField({
      name: "keywords", label: bl({ en: "Keywords (one per line)", ja: "キーワード（1行に1つ）" }), type: "textarea",
      value: editing && editing.kind === "keyword" ? (editing.keywords || []).join("\n") : "",
      placeholder: "BLUEFIN\nREDCEDAR\nProject Falcon",
      hint: bl({ en: "Each line is flagged wherever it appears (case-sensitive substring). Up to 256 entries.", ja: "各行の語句が、文中のどこに現れても検出されます（大文字と小文字は区別します）。256件まで入力できます。" }),
    });
    // Live preview: count matches against a sample, labeled approximate. A pattern the server would refuse is not
    // counted; the preview says why instead.
    const sampleF = uiField({ name: "sample", label: bl({ en: "Try it (paste sample text)", ja: "試す（サンプルの文章を貼り付け）" }), type: "textarea", placeholder: bl({ en: "Paste text here to see how many matches it finds…", ja: "ここに文章を貼り付けると、一致した数が表示されます…" }) });
    const previewOut = el("div", { class: "ui-field-hint", text: "" });

    const regexWrap = el("div", {}, [patternF.el, ciF.el]);
    const keywordWrap = el("div", {}, [keywordsF.el]);
    const syncKind = () => { const k = kindF.get(); regexWrap.style.display = k === "regex" ? "" : "none"; keywordWrap.style.display = k === "keyword" ? "" : "none"; runPreview(); };
    kindF.el.querySelector("select").addEventListener("change", syncKind);
    [patternF, keywordsF, sampleF].forEach((f) => { const inp = f.el.querySelector("textarea"); if (inp) inp.addEventListener("input", runPreview); });
    ciF.el.querySelector("input").addEventListener("change", runPreview);

    function runPreview() {
      const sample = sampleF.get();
      if (!sample) { previewOut.textContent = ""; return; }
      let n = 0;
      previewOut.style.color = "";
      if (kindF.get() === "regex") {
        const pat = patternF.get();
        if (!pat) { previewOut.textContent = ""; return; }
        const check = dlpPatternCheck(pat, ciF.get());
        if (check.problem) { previewOut.textContent = bl({ en: "This pattern cannot be saved. ", ja: "このパターンは保存できません。" }) + check.problem; return; }
        if (!check.regex) { previewOut.textContent = bl({ en: "This pattern cannot be tried here. Saving checks it.", ja: "このパターンは、ここでは試せません。保存するときに確かめます。" }); return; }
        for (const _ of sample.matchAll(check.regex)) n++;
      } else {
        const kws = keywordsF.get().split("\n").map((s) => s.trim()).filter(Boolean);
        kws.forEach((kw) => { let idx = 0; while ((idx = sample.indexOf(kw, idx)) >= 0) { n++; idx += kw.length; } });
      }
      previewOut.textContent = bl({ en: n + " match(es) in the sample (approximate preview).", ja: "サンプルの中で" + n + "件一致しました（目安）。" });
      previewOut.style.color = n > 0 ? "" : "var(--ui-muted, #888)";
    }

    const submit = el("button", { class: "ui-btn ui-btn-primary", text: bl({ en: "Save", ja: "保存" }), onClick: onSave });
    const saveError = el("div", { class: "ui-state ui-state-error", role: "alert", style: "display:none" });
    const modal = uiModal({
      title: editing ? bl({ en: "Edit identifier", ja: "識別子を編集" }) : bl({ en: "Add custom identifier", ja: "カスタム識別子を追加" }),
      body: [nameF.el, descF.el, kindF.el, regexWrap, keywordWrap, sampleF.el, previewOut, saveError],
      footer: [
        el("button", { class: "ui-btn", text: bl({ en: "Cancel", ja: "キャンセル" }), onClick: () => modal.close() }),
        submit,
      ],
    });
    syncKind();
    nameF.focus();

    async function onSave() {
      if (submit.disabled) return;
      saveError.style.display = "none"; saveError.title = "";
      if (!nameF.validate()) { nameF.focus(); return; }
      const kind = kindF.get();
      const spec = { name: nameF.get(), description: descF.get(), kind };
      // The server's rules, checked here first so a refusal is explained before anything is sent.
      if (kind === "regex") {
        const check = dlpPatternCheck(patternF.get(), ciF.get());
        if (check.problem) { patternF.setError(check.problem); patternF.focus(); return; }
        spec.pattern = patternF.get();
        if (ciF.get()) spec.case_insensitive = true;
      } else {
        const problem = dlpKeywordProblem(keywordsF.get());
        if (problem) { keywordsF.setError(problem); keywordsF.focus(); return; }
        spec.keywords = keywordsF.get().split("\n").map((s) => s.trim()).filter(Boolean);
      }
      // Duplicate-name guard (client-side; the backend also rejects).
      const dupe = _specs.some((c, i) => c.name === spec.name && i !== index);
      if (dupe) { nameF.setError(bl({ en: "An identifier with this name already exists.", ja: "同じ名前の識別子がすでにあります。" })); return; }
      if (index == null && _specs.length >= 64) {
        saveError.textContent = bl({ en: "Up to 64 custom identifiers can be defined. Delete one before adding another.", ja: "カスタム識別子は64件までです。追加するには、先にどれかを削除してください。" });
        saveError.style.display = "";
        return;
      }
      const next = _specs.slice();
      if (index != null) next[index] = spec; else next.push(spec);
      submit.disabled = true;
      try { await save(next, editing ? bl({ en: "Identifier updated", ja: "識別子を更新しました。" }) : bl({ en: "Identifier added", ja: "識別子を追加しました。" }), stamp); if (library.current()) modal.close(); }
      catch (e) {
        if (!library.current()) return;
        saveError.textContent = String(e.message || e);
        saveError.title = (e && e.detail) || "";
        saveError.style.display = "";
        saveError.scrollIntoView({ block: "nearest" });
      } finally { submit.disabled = false; }
    }
  }

  return load();
}
