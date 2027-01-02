'use strict';

/** Checks and Markdown helpers that the Korean and the overseas incident documents share. */

const fs = require('node:fs');
const path = require('node:path');

const BASIS_LABEL = { official: '당국', company: '회사', reported: '보도', claimed: '주장', unknown: '모름' };
const SOURCE_KINDS = ['official', 'company', 'news', 'analysis'];
const UNKNOWN_PROBLEM = 'P99';
const MAP_DOC = 'docs/KOREA_INCIDENTS_2025_2026.md'; // the problems and their countermeasures
const BY_PROBLEM = 'BY_PROBLEM.md'; // in docs/korea and in docs/world: the incidents of every problem

// GitHub shows a page without headings, tables and links when it is too large. So a month with many incidents
// can have a page of its own: write it into `months_with_own_page`. When one page is not enough for a month, add a
// day as well: '2026-12-16' is the page for everything from that day to the end of the month.
const ownMonth = (holder, incident) => (holder.months_with_own_page ?? [])
  .filter((from) => from.startsWith(incident.disclosed.slice(0, 7)) && from <= incident.disclosed).sort().at(-1) ?? '';
/** Incidents in Korea stand on one page for every year in which they became known. Before this year there were only a few. */
const FIRST_YEAR = 2025;
const koreaPage = (korea, incident) => `docs/korea/${ownMonth(korea, incident) || Math.max(FIRST_YEAR, Number(incident.disclosed.slice(0, 4)))}.md`;

// ---------------------------------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------------------------------
const isText = (value) => typeof value === 'string' && value.trim() !== '' && value === value.trim() && !/\p{Cc}|\b(?:TODO|TBD|FIXME)\b/u.test(value);
const isDay = (value) => {
  const match = /^(\d{4})-(\d{2})(?:-(\d{2}))?$/.exec(value);
  if (!match) return false;
  const [year, month, day] = [Number(match[1]), Number(match[2]), Number(match[3] ?? 1)];
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
};
const isHttps = (value) => {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password && !/[\s()<>|]|[?&]utm_/.test(value);
  } catch {
    return false;
  }
};

/** Windows finds README.md as readme.md too, GitHub does not. Nothing outside of `root` counts. */
function existsExactly(root, full) {
  const rest = path.relative(root, full);
  if (path.isAbsolute(rest) || rest.split(path.sep)[0] === '..') return false;
  let folder = root;
  return rest.split(path.sep).filter(Boolean).every((name) => {
    const found = fs.statSync(folder).isDirectory() && fs.readdirSync(folder).includes(name);
    folder = path.join(folder, name);
    return found;
  });
}

/** JSON.parse keeps the last of two equal keys and says nothing. That hides a lost text after a merge. */
function parseData(file, text) {
  const plain = text.replace(/^\ufeff/, ''); // some Windows editors write a BOM
  let keys = 0;
  let data;
  try {
    data = JSON.parse(plain, (key, value) => {
      if (value && typeof value === 'object' && !Array.isArray(value)) keys += Object.keys(value).length;
      return value;
    });
  } catch (e) {
    throw new Error(`${file} is not valid JSON: ${e.message}`);
  }
  const written = [...plain.matchAll(/"(?:[^"\\]|\\.)*"(\s*:)?/g)].filter((match) => match[1]).length;
  if (written !== keys) throw new Error(`${file}: a key is there twice in the same object`);
  return data;
}

/** Collects everything that is wrong, so that one run shows all of it. */
function createReport() {
  const wrong = [];
  const say = (where, what) => wrong.push(`${where}: ${what}`);
  const needText = (where, item, keys) => {
    for (const key of keys) if (!isText(item[key])) say(where, `"${key}" is empty, or has a line break, spaces at its ends or a TODO`);
  };
  const unique = (where, values) => {
    for (const value of new Set(values.filter((item, index) => values.indexOf(item) !== index))) say(where, `"${value}" is there twice`);
  };
  /** A misspelt optional field would be left out of the documents without a word. */
  const onlyKeys = (where, item, keys) => {
    for (const key of Object.keys(item)) if (!keys.includes(key)) say(where, `there is no field "${key}"`);
  };
  /** One day of tolerance: the day begins in Korea before it does in the time zone of CI. */
  const checkAsOf = (where, value, now) => {
    if (!isDay(value) || value.length !== 10) say(where, 'must be a date such as 2027-01-02');
    else if (Date.parse(value) > now + 86400000) say(where, 'is in the future');
  };
  const needKnown = (where, ids, known) => {
    if (!Array.isArray(ids) || ids.length === 0) return say(where, 'needs at least one problem id');
    unique(where, ids);
    for (const id of ids) if (!known.has(id)) say(where, `there is no problem "${id}"`);
    return undefined;
  };

  const checkOwnMonths = (where, holder, incidents) => {
    const months = holder.months_with_own_page ?? [];
    if (!Array.isArray(months) || months.some((month) => typeof month !== 'string')) return say(where, '"months_with_own_page" must be a list such as ["2026-12"]');
    unique(where, months);
    for (const month of months) {
      if (!isDay(month) || !incidents.some((incident) => isDay(incident.disclosed) && ownMonth(holder, incident) === month)) say(where, `no incident became known in "${month}", so it needs no page`);
    }
    return undefined;
  };

  /** What holds for every incident, in Korea or elsewhere. `causeKeys` = the texts that a cause must have. */
  function checkIncident(incident, { types, sectors, basis, asOf, problemIds, causeKeys, sourceKeys = [] }) {
    const where = incident.id;
    const sources = Array.isArray(incident.sources) ? incident.sources : [];
    if (!isText(where) || !/^[a-z0-9]+(-[a-z0-9]+)*$/.test(where)) say(where, 'an id has small letters, digits and hyphens');
    for (const [key, value] of Object.entries(incident)) {
      if (typeof value === 'string' && /https?:\/\/|\]\(/.test(value)) say(where, `an address in "${key}" belongs into "sources"`);
    }
    if (!Object.hasOwn(types, incident.type)) say(where, `there is no type "${incident.type}"`);
    if (!Object.hasOwn(sectors, incident.sector)) say(where, `there is no kind of business "${incident.sector}" in "sectors"`);
    needText(where, incident, ['occurred', 'lesson_ko']);
    if (incident.occurred !== 'unknown' && /[a-z]/i.test(incident.occurred)) say(where, '"occurred" must be dates with words in Korean, or unknown');
    if (!isDay(incident.disclosed)) say(where, '"disclosed" must be 2026-05 or 2026-05-31');
    else if (incident.disclosed > asOf) say(where, '"disclosed" is later than "as_of"; update "as_of" too');
    const began = /\d{4}(?:-\d{2}){0,2}/.exec(incident.occurred)?.[0] ?? '';
    if (incident.type === 'incident' && began.slice(0, incident.disclosed?.length) > incident.disclosed) say(where, 'became known before it happened');
    needKnown(where, incident.problems, problemIds);
    if (!incident.causes?.length) say(where, 'needs a cause; write basis "unknown" when nobody published it');
    for (const cause of incident.causes ?? []) {
      if (!causeKeys.every((key) => isText(cause[key]))) say(where, 'a cause is empty');
      if (!Object.hasOwn(basis, cause.basis)) say(where, `there is no basis "${cause.basis}"`);
    }
    const nothingConfirmed = (incident.causes ?? []).every((cause) => ['unknown', 'claimed'].includes(cause.basis));
    if (nothingConfirmed && !incident.problems?.includes(UNKNOWN_PROBLEM)) say(where, `no cause is confirmed, so add ${UNKNOWN_PROBLEM}`);
    if (!Array.isArray(incident.unknowns_ko) || !incident.unknowns_ko.every(isText)) say(where, 'bad "unknowns_ko"');
    if (!sources.length) say(where, 'needs a source');
    unique(where, sources.map((source) => source.url));
    for (const source of sources) {
      onlyKeys(where, source, ['publisher', 'url', 'date', 'kind', ...sourceKeys]);
      if (!isText(source.publisher)) say(where, 'a source has no publisher');
      if (!isHttps(source.url)) say(where, `not a plain https address: ${source.url}`);
      if (source.date !== undefined && !isDay(source.date)) say(where, `bad date: ${source.date}`);
      else if (source.date > asOf) say(where, `a source is from ${source.date}, later than "as_of"`);
      if (!SOURCE_KINDS.includes(source.kind)) say(where, `there is no kind of source "${source.kind}"`);
    }
  }

  return { wrong, say, needText, unique, onlyKeys, checkAsOf, needKnown, checkOwnMonths, checkIncident };
}

// ---------------------------------------------------------------------------------------------------
// Markdown
// ---------------------------------------------------------------------------------------------------
// Plain text goes into Markdown: a | would split a table cell, < would start HTML.
const md = (text) => text.replace(/</g, '&lt;').replace(/\|/g, '\\|').replace(/~/g, '\\~').replace(/\*/g, '\\*');
// Fields that may have links, `code` and **bold** in them: only < and ~ are made harmless (1~8 ... 9~10 would be struck out).
const rich = (text) => text.split(/(`[^`]*`)/).map((part, index) => (index % 2 ? part : part.replace(/</g, '&lt;').replace(/~/g, '\\~'))).join('');
const link = (label, url) => `[${md(label)}](${url})`;
const anchor = (id) => `<a id="${id.toLowerCase()}"></a>`;
const count = (items, test) => items.filter(test).length;
const generated = (file) => `<!-- 자동으로 만든 문서입니다. 직접 고치지 마세요. ${file} 를 고치고 node tools/incident_map.js --write 를 실행하세요. -->`;

function newestFirst(incidents) {
  return [...incidents].sort((a, b) => (a.disclosed === b.disclosed
    ? a.id.localeCompare(b.id, 'en')
    : (a.disclosed < b.disclosed ? 1 : -1)));
}

/** '2026-12' -> '2026년 12월', '2026-12-16' -> '2026년 12월 16일부터' */
const monthName = (month) => `${month.slice(0, 4)}년 ${Number(month.slice(5, 7))}월${month.slice(8) && ` ${Number(month.slice(8))}일부터`}`;
/** What is not on a page because these months have a page of their own: '(11월, 12월 제외)'. The year of the page is left out. */
function withoutMonths(months, year) {
  const short = months.every((month) => month.slice(0, 4) === year); // '2024년 7월, 6월' would read as June 2024
  const names = [...months].sort().map((month) => (short ? monthName(month).slice(6) : monthName(month)));
  return names.length ? `(${names.join(', ')} 제외)` : '';
}

/** The incidents of every problem on one page. In the map itself they would make the page too large for GitHub. */
function renderByProblem({ data, title, intro, problems, incidents, toIncident }) {
  const out = [generated(data), `# ${title}`, '', intro, ''];
  for (const problem of problems) {
    const list = newestFirst(incidents.filter((incident) => incident.problems.includes(problem.id)));
    if (!list.length) continue;
    out.push(`## ${anchor(problem.id)}${problem.id} ${md(problem.name_ko)}: ${list.length}건`, '',
      `[설명과 대비책](../${path.posix.basename(MAP_DOC)}#${problem.id.toLowerCase()})`, '',
      ...list.map((incident) => `- ${incident.disclosed} ${toIncident(incident)}`), '');
  }
  return out.join('\n');
}

module.exports = {
  BASIS_LABEL, SOURCE_KINDS, UNKNOWN_PROBLEM, MAP_DOC, BY_PROBLEM, FIRST_YEAR, ownMonth, koreaPage, monthName, withoutMonths, renderByProblem, isText, isDay, isHttps, existsExactly, parseData, createReport, md, rich, link, anchor, count, generated, newestFirst,
};
