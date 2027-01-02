'use strict';

/**
 * Finds links between the documents of this repository that lead nowhere: a file that was moved, or a heading
 * that was renamed. Also finds **bold** text that GitHub would show together with its stars.
 *
 *   node tools/check_links.js     exit code 1 when something is found
 *
 * It does not open addresses on the internet. Whether a news page still exists has to be looked at separately.
 */

const fs = require('node:fs');
const path = require('node:path');
const { existsExactly } = require('./incident_common');

const SKIPPED = new Set(['.git', 'node_modules', '__pycache__']);

/** Lines without code: examples inside ``` or `...` are not links. */
function* textLines(markdown) {
  let fence = '';
  for (const line of markdown.split(/\r?\n/)) {
    const mark = /^ {0,3}>?\s*(`{3,}|~{3,})/.exec(line)?.[1];
    if (mark && !fence) fence = mark;
    else if (mark && mark[0] === fence[0] && mark.length >= fence.length) fence = '';
    else if (!fence) yield line;
  }
}

/** The name that GitHub gives to a heading: small letters, no punctuation, a hyphen for every blank. */
const slugOf = (heading) => heading
  .replace(/<[^>]*>/g, '').replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1').trim().toLowerCase()
  .replace(/[^\p{L}\p{M}\p{N}\s_-]/gu, '').replace(/\s/g, '-');

function anchorsOf(markdown) {
  const anchors = new Set(), seen = new Map();
  for (const line of textLines(markdown)) {
    for (const [, id] of line.matchAll(/<a\s+(?:id|name)="([^"]+)"/g)) anchors.add(id);
    const heading = /^ {0,3}#{1,6}\s+(.*?)\s*#*$/.exec(line)?.[1];
    if (heading === undefined) continue;
    const slug = slugOf(heading), before = seen.get(slug) ?? 0;
    seen.set(slug, before + 1);
    anchors.add(before ? `${slug}-${before}` : slug);
  }
  return anchors;
}

const TARGET = '(?:<([^<>]+)>|((?:[^()\\s<>]|\\([^()\\s]*\\))+))';
const LINKS = [
  new RegExp(`\\]\\(${TARGET}(?:\\s+(?:"[^"]*"|'[^']*'))?\\s*\\)`, 'g'),
  new RegExp(`^ {0,3}\\[(?!\\^)[^\\]]+\\]:\\s+${TARGET}`, 'g'), // [name]: address
  /<(?:a|img)\s[^>]*?(?:href|src)="(([^"]+))"/g,
];
const targetsIn = (line) => LINKS.flatMap((links) => [...line.matchAll(links)].map((match) => match[1] ?? match[2]));

function decoded(text) {
  try {
    return decodeURIComponent(text);
  } catch {
    return text; // %ZZ: then it is a file with this name, or nothing
  }
}

function documentsIn(folder) {
  return fs.readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    if (SKIPPED.has(entry.name)) return [];
    const full = path.join(folder, entry.name);
    return entry.isDirectory() ? documentsIn(full) : entry.name.endsWith('.md') ? [full] : [];
  });
}

/** Every broken link as "document: target". */
function brokenLinks(root) {
  const cache = new Map(), known = new Map(), broken = [];
  const exists = (full) => {
    if (!known.has(full)) known.set(full, existsExactly(root, full));
    return known.get(full);
  };
  const anchors = (file) => {
    if (!cache.has(file)) cache.set(file, anchorsOf(fs.readFileSync(file, 'utf8')));
    return cache.get(file);
  };
  for (const file of documentsIn(root)) {
    for (const line of textLines(fs.readFileSync(file, 'utf8'))) {
      for (const target of targetsIn(line.replace(/`[^`]*`/g, '``'))) {
        if (/^[a-z][a-z\d+.-]*:/i.test(target)) continue; // https:, mailto:
        const [name, anchor] = target.split('#').map(decoded);
        const full = name ? path.resolve(path.dirname(file), name) : file;
        const fine = exists(full) && (!anchor || !full.endsWith('.md') || anchors(full).has(anchor));
        if (!fine) broken.push(`${path.relative(root, file).split(path.sep).join('/')}: ${target}`);
      }
    }
  }
  return broken;
}

/**
 * Bold text that stays plain. GitHub does not end it at **(예)**는, where a sign stands before the stars and a
 * letter behind them. In Korean a particle often follows. **(예)는** or (**예**)는 works. Not checked: three stars in a
 * row, and bold text across cells of a table.
 */
function plainStars(line) {
  const text = line.replace(/`[^`]*`/g, (code) => `\`${'x'.repeat(code.length - 2)}\``);
  const isSign = (char) => /[\p{P}$+<=>^`|~]/u.test(char); // GitHub counts only the symbols of ASCII, so ℃ is not a sign
  const isBlank = (char) => char === undefined || /\s/.test(char);
  let open = false;
  for (const { index } of text.matchAll(/(?<![\\*])\*\*(?!\*)/g)) {
    const [inside, outside] = open ? [text[index - 1], text[index + 2]] : [text[index + 2], text[index - 1]];
    if (isBlank(inside) || (isSign(inside) && !isBlank(outside) && !isSign(outside))) return true;
    open = !open;
  }
  return open;
}

// From a line that begins with one of these tags to the next empty line GitHub reads no Markdown at all.
const HTML_BLOCK = /^ {0,3}<\/?(?:details|summary|div|p|table|thead|tbody|tr|td|th|center|h[1-6]|[uo]l|li|d[ldt]|blockquote|section|header|footer|hr)\b/i;

/** Every line with such stars as "document: line". */
const shownStars = (root) => documentsIn(root).flatMap((file) => {
  let inHtml = false;
  return [...textLines(fs.readFileSync(file, 'utf8'))].filter((line) => {
    inHtml = line.trim() !== '' && (inHtml || HTML_BLOCK.test(line));
    return inHtml ? line.includes('**') : plainStars(line);
  }).map((line) => `${path.relative(root, file).split(path.sep).join('/')}: ${line.trim().slice(0, 100)}`);
});

if (require.main === module) {
  const root = path.resolve(__dirname, '..');
  const broken = brokenLinks(root), stars = shownStars(root);
  for (const item of broken) console.error(`Broken link in ${item}`);
  for (const item of stars) console.error(`Bold text must begin and end in one line, next to a letter or a blank. Otherwise GitHub can show the stars: ${item}`);
  console.log(broken.length || stars.length ? `${broken.length} broken links, ${stars.length} lines with visible stars` : 'All links between the documents lead somewhere.');
  process.exitCode = broken.length || stars.length ? 1 : 0;
}

module.exports = { anchorsOf, brokenLinks, plainStars, shownStars, slugOf };
