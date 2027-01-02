'use strict';

/** Checks and Markdown helpers that the Korean and the overseas incident documents share. */

const fs = require('node:fs');
const path = require('node:path');

const BASIS_LABEL = { official: '당국', company: '회사', reported: '보도', claimed: '주장', unknown: '모름' };
const SOURCE_KINDS = ['official', 'company', 'news', 'analysis'];
const UNKNOWN_PROBLEM = 'P99';
/** No authority, company or newspaper has confirmed any cause. */
const nothingConfirmed = (incident) => (incident.causes ?? []).every((cause) => ['unknown', 'claimed'].includes(cause.basis));
/** Something about the cause is open, for example the way in. */
const isUnclear = (incident) => nothingConfirmed(incident) || incident.causes.some((cause) => cause.basis === 'unknown');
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
      if (!isDay(month)) say(where, `"${month}" in "months_with_own_page" must be a month such as "2026-12" or a day such as "2026-12-16"`);
      else if (!incidents.some((incident) => isDay(incident.disclosed) && ownMonth(holder, incident) === month)) say(where, `no incident became known in "${month}", so it needs no page`);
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
    // This number follows from the causes. Were it a matter of taste, the count would depend on who wrote the record.
    const hasUnknown = [incident.problems].flat().includes(UNKNOWN_PROBLEM);
    if (isUnclear(incident) && !hasUnknown) say(where, `a cause is not known or not confirmed, so add ${UNKNOWN_PROBLEM}`);
    if (!isUnclear(incident) && hasUnknown) say(where, `${UNKNOWN_PROBLEM} needs a cause with the basis "unknown" that says what nobody has published`);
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

  /** Incidents that somebody met on the way and that are not in the list yet: one line each, for whoever goes on. */
  const checkWaiting = (waiting, asOf, incidents) => {
    const where = 'coverage.waiting_ko';
    if (!Array.isArray(waiting)) return say(where, 'must be a list; it may be empty');
    if (waiting.some((item) => !item || typeof item !== 'object')) return say(where, 'every entry needs "date", "name_ko", "cause_public" and "url"');
    unique(where, waiting.map((item) => item.name_ko));
    for (const item of waiting) {
      onlyKeys(where, item, ['date', 'name_ko', 'cause_public', 'url']);
      needText(where, item, ['name_ko']);
      if (/https?:\/\/|\]\(/.test(item.name_ko)) say(where, `an address in "name_ko" belongs into "url": ${item.name_ko}`);
      if (incidents.some((incident) => incident.name_ko === item.name_ko)) say(where, `is in the list of incidents already, take it out here: ${item.name_ko}`);
      if (!isDay(item.date) || item.date > asOf) say(where, `bad date: ${item.date}`);
      if (!isHttps(item.url)) say(where, `not a plain https address: ${item.url}`);
      if (typeof item.cause_public !== 'boolean') say(where, `"cause_public" must be true or false: ${item.name_ko}`);
    }
    return undefined;
  };

  return { wrong, say, needText, unique, onlyKeys, checkAsOf, needKnown, checkOwnMonths, checkIncident, checkWaiting };
}

// ---------------------------------------------------------------------------------------------------
// Markdown
// ---------------------------------------------------------------------------------------------------
// Plain text goes into Markdown: a | would split a table cell, < would start HTML.
const md = (text) => text.replace(/</g, '&lt;').replace(/\|/g, '\\|').replace(/~/g, '\\~').replace(/\*/g, '\\*');
// Fields that may have links, `code` and **bold** in them: only < and ~ are made harmless (1~8 ... 9~10 would be struck out).
const rich = (text) => text.split(/(`[^`]*`)/).map((part, index) => (index % 2 ? part : part.replace(/</g, '&lt;').replace(/~/g, '\\~'))).join('');
// The words of a link: a single ] or a \ at the end would break it.
const linkText = (text) => text.replace(/[\\`*_[\]|~]/g, '\\$&').replace(/</g, '&lt;');
const link = (text, url) => `[${linkText(text)}](${url})`;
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
/** A month split at two days: the page that begins on the first one ends before the other one. */
const isLaterDay = (other, day) => day.length > 7 && other.startsWith(day.slice(0, 7)) && other > day;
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

/** The incidents of `coverage.waiting_ko`, newest first. */
function renderWaiting(waiting) {
  if (!waiting.length) return [];
  const rows = [...waiting].sort((a, b) => (a.date === b.date ? (a.name_ko < b.name_ko ? -1 : 1) : (a.date < b.date ? 1 : -1)));
  return ['', `**찾았지만 아직 정리하지 못한 사고 ${rows.length}건**`, '',
    '다른 사고를 확인하다가 찾은 것입니다. 링크한 글만 읽었고 다른 출처와 비교하지 않아서, 사고 목록과 개수에는 넣지 않았습니다. 원인이 공개된 것부터 정리해 주세요.', '',
    '| 알려진 날 | 사고 | 원인 | 링크 |', '|---|---|---|---|',
    ...rows.map((item) => `| ${item.date} | ${md(item.name_ko)} | ${item.cause_public ? '공개됨' : '모름'} | ${link(new URL(item.url).hostname, item.url)} |`)];
}

/** When it happened and when somebody outside first knew. The day means the same in every list, see FIRST_DAY and DECISION_DAY. */
const SHOWN_AS = { incident: '처음 알려짐', enforcement: '처분 공개' };
const whenItWas = (incident) => `- **일어난 때**: ${incident.occurred === 'unknown' ? '확인하지 못함' : md(incident.occurred)} / **${SHOWN_AS[incident.type] || '공개'}**: ${incident.disclosed}`;
const FIRST_DAY = '"처음 알려짐"은 누리집 공지, 피해자에게 보낸 문자나 메일, 첫 기사 가운데 우리가 찾은 가장 이른 날입니다.';
const DECISION_DAY = '"처분 공개"는 당국의 처분이나 판결이 공개된 날입니다. 사고는 그 전에 이미 알려졌을 수 있습니다.';

module.exports = {
  BASIS_LABEL, SOURCE_KINDS, UNKNOWN_PROBLEM, nothingConfirmed, MAP_DOC, BY_PROBLEM, FIRST_YEAR, ownMonth, koreaPage, monthName, isLaterDay, withoutMonths, renderByProblem, renderWaiting, whenItWas, FIRST_DAY, DECISION_DAY, isText, isDay, isHttps, existsExactly, parseData, createReport, md, rich, link, linkText, anchor, count, generated, newestFirst,
};
