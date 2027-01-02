'use strict';

/**
 * Checks docs/WORLD_INCIDENTS_2025_2026.json and writes the pages about incidents outside Korea: first the
 * text in the language of the country, below it the Korean translation. Started by incident_map.js.
 *
 * The texts in both languages are summaries written for this repository, never copied from an article.
 * Only `quotes` and rules with `verbatim: true` are copies, and only of texts that are free of copyright.
 */

const path = require('node:path');
const {
  BASIS_LABEL, BY_PROBLEM, ownMonth, monthName, isLaterDay, withoutMonths, renderByProblem, renderWaiting, whenItWas, FIRST_DAY, DECISION_DAY, isText, isDay, isHttps, createReport, md, rich, link, linkText, anchor, count, generated, newestFirst,
} = require('./incident_common');

const DATA = 'docs/WORLD_INCIDENTS_2025_2026.json';
const DOC = 'docs/WORLD_INCIDENTS_2025_2026.md';
const RULES_DOC = 'docs/world/RULES.md';
const KOREA_MAP = 'KOREA_INCIDENTS_2025_2026.md'; // the problems and their countermeasures
const HANGUL = /[\uac00-\ud7a3]/;
// The letters that a text in this language must have. All other languages here use Latin letters.
const LETTERS = {
  ja: /[\u3040-\u30ff]|\p{Script=Han}/u, 'zh-Hant': /\p{Script=Han}/u, 'zh-Hans': /\p{Script=Han}/u, th: /\p{Script=Thai}/u,
  uk: /\p{Script=Cyrillic}/u, ru: /\p{Script=Cyrillic}/u, ko: HANGUL,
};
const OWN_SUMMARY = 'own summary';
const MAX_QUOTE = 1200; // characters: a quote shows the decisive sentences, not the whole document

// ---------------------------------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------------------------------
function findProblems(world, korea, now = Date.now()) {
  const { wrong, say, needText, unique, onlyKeys, checkAsOf, needKnown, checkOwnMonths, checkIncident, checkWaiting } = createReport();
  const problemIds = new Set(korea.problems.map((problem) => problem.id));
  const pages = new Set(world.pages.map((page) => page.key));
  const needBoth = (where, item, names) => {
    needText(where, item, names.flatMap((name) => [`${name}_orig`, `${name}_ko`]));
    for (const name of names) {
      if (HANGUL.test(item[`${name}_orig`] ?? '')) say(where, `"${name}_orig" must be in the language of the country`);
      if (!HANGUL.test(item[`${name}_ko`] ?? '')) say(where, `"${name}_ko" must be Korean`);
    }
  };
  const needLetters = (where, lang, item, names) => {
    for (const name of names) {
      const text = item[`${name}_orig`] ?? '';
      if (text && !(LETTERS[lang] ?? /\p{Script=Latin}/u).test(text)) say(where, `"${name}_orig" is not written in the language "${lang}"`);
    }
  };
  const needPlace = (where, item) => {
    if (!Object.hasOwn(world.countries, item.country)) say(where, `name the country "${item.country}" in "countries"`);
    if (!Object.hasOwn(world.languages, item.lang)) say(where, `name the language "${item.lang}" in "languages"`);
  };

  needText('the world data', world, ['title_ko', 'written_by']);
  checkAsOf('world as_of', world.as_of, now);
  if (world.months_with_own_page) say('world', '"months_with_own_page" belongs to a region in "pages"');
  unique('world incidents', [...korea.incidents, ...world.incidents].map((incident) => incident.id));
  unique('world incidents', world.incidents.map((incident) => incident.name_ko));
  unique('pages', world.pages.map((page) => page.file));
  const pageOfCountry = new Map();
  for (const page of world.pages) {
    if (!/^docs\/world\/[A-Z_]+\.md$/.test(page.file) || [RULES_DOC, `docs/world/${BY_PROBLEM}`].includes(page.file)) say(page.key, `bad file name ${page.file}`);
    onlyKeys(page.key, page, ['key', 'file', 'months_with_own_page', 'title_ko', 'short_ko', 'intro_ko']);
    needText(page.key, page, ['title_ko', 'intro_ko', ...(page.short_ko === undefined ? [] : ['short_ko'])]);
    checkOwnMonths(page.key, page, world.incidents.filter((incident) => incident.page === page.key));
  }
  for (const incident of world.incidents) {
    const where = incident.id;
    if (!pages.has(incident.page)) say(where, `there is no page "${incident.page}"`);
    if (!pageOfCountry.has(incident.country)) pageOfCountry.set(incident.country, incident.page);
    else if (pageOfCountry.get(incident.country) !== incident.page) say(where, `other incidents of ${incident.country} are on the page "${pageOfCountry.get(incident.country)}"`);
    onlyKeys(where, incident, ['id', 'page', 'country', 'lang', 'type', 'sector', 'name_orig', 'name_ko', 'org_orig', 'org_ko', 'occurred', 'disclosed', 'summary_orig', 'summary_ko', 'scale_orig', 'scale_ko', 'causes', 'response_orig', 'response_ko', 'quotes', 'problems', 'unknowns_ko', 'lesson_ko', 'sources']);
    needPlace(where, incident);
    needLetters(where, incident.lang, incident, ['summary', 'response']);
    needBoth(where, incident, ['name', 'org', 'summary', 'scale', 'response']);
    checkIncident(incident, { types: world.types, sectors: korea.sectors, basis: korea.basis, asOf: world.as_of, problemIds, causeKeys: ['cause_orig', 'cause_ko'], sourceKeys: ['lang', 'opened'] });
    const sources = Array.isArray(incident.sources) ? incident.sources : [];
    for (const source of sources) {
      if (source.lang && !Object.hasOwn(world.languages, source.lang)) say(where, `name the language "${source.lang}"`);
      if (typeof source.opened !== 'boolean') say(where, 'write "opened": true only for a source whose text you have read, otherwise false');
    }
    if (!sources.some((source) => source.opened)) say(where, 'needs a source that somebody has read');
    for (const quote of incident.quotes ?? []) {
      onlyKeys(where, quote, ['text_orig', 'text_ko', 'lang', 'publisher', 'source_url', 'free_text_reason']);
      const lang = quote.lang ?? incident.lang;
      if (!Object.hasOwn(world.languages, lang)) say(where, `name the language "${lang}"`);
      needBoth(where, quote, ['text']);
      needLetters(where, lang, quote, ['text']);
      needText(where, quote, ['publisher', 'free_text_reason']);
      if (!isHttps(quote.source_url)) say(where, `not a plain https address: ${quote.source_url}`);
      if ((quote.text_orig ?? '').length > MAX_QUOTE) say(where, 'a quote is too long');
    }
  }
  for (const rule of world.rules) {
    const where = rule.id;
    onlyKeys(where, rule, ['id', 'country', 'lang', 'topic', 'law_orig', 'law_ko', 'article', 'text_orig', 'text_ko', 'verbatim', 'free_text_reason', 'deadline_ko', 'who_ko', 'authority_orig', 'authority_ko', 'source_url', 'report_url', 'version', 'notes_ko']);
    needPlace(where, rule);
    needLetters(where, rule.lang, rule, ['text']);
    needBoth(where, rule, ['law', 'text', 'authority']);
    needText(where, rule, ['article', 'deadline_ko', 'who_ko', 'free_text_reason']);
    if (typeof rule.verbatim !== 'boolean') say(where, '"verbatim" must be true or false');
    else if (rule.verbatim === (rule.free_text_reason === OWN_SUMMARY)) say(where, `"free_text_reason" says why the text may be copied; "${OWN_SUMMARY}" is only for verbatim false`);
    for (const url of [rule.source_url, ...(rule.report_url ? [rule.report_url] : [])]) if (!isHttps(url)) say(where, `not a plain https address: ${url}`);
  }
  const ruleIds = new Set(world.rules.map((rule) => rule.id));
  unique('world rules', world.rules.map((rule) => rule.id));
  unique('rules_overview', world.rules_overview.map((item) => item.country));
  for (const item of world.rules_overview) {
    const where = `rules_overview ${item.country}`;
    onlyKeys(where, item, ['country', 'applies_ko', 'authority_deadline_ko', 'people_deadline_ko', 'first_step_ko', 'authority_ko', 'report_url', 'rule_ids']);
    needText(where, item, ['applies_ko', 'authority_deadline_ko', 'people_deadline_ko', 'first_step_ko', 'authority_ko']);
    if (item.report_url && !isHttps(item.report_url)) say(where, `not a plain https address: ${item.report_url}`);
    if (!item.rule_ids?.length || !item.rule_ids.every((id) => ruleIds.has(id))) say(where, '"rule_ids" must name rules in this file');
  }
  for (const country of new Set(world.rules.map((rule) => rule.country))) {
    if (country !== 'INTL' && !world.rules_overview.some((item) => item.country === country)) say(country, 'has rules but no line in "rules_overview"');
  }
  for (const item of world.statistics) {
    needPlace(item.name_ko, item);
    needLetters(item.name_ko, item.lang, item, ['what']);
    needBoth(item.name_ko, item, ['name', 'what']);
    needText(item.name_ko, item, ['period', 'publisher']);
    if (!isHttps(item.url)) say(item.name_ko, `not a plain https address: ${item.url}`);
  }
  const incidentIds = new Set(world.incidents.map((incident) => incident.id));
  for (const finding of world.findings) {
    const where = `finding "${finding.what_ko}"`;
    needText(where, finding, ['what_ko', 'why_ko']);
    needKnown(where, finding.problems, problemIds);
    if (!finding.incidents?.length || !finding.incidents.every((id) => incidentIds.has(id))) say(where, '"incidents" must name incidents in this file');
  }
  for (const text of [...world.reading_ko, ...world.coverage.limits_ko]) if (!isText(text)) say('world', 'an empty text');
  checkWaiting(world.coverage.waiting_ko, world.as_of, [...korea.incidents, ...world.incidents]);
  return wrong;
}

// ---------------------------------------------------------------------------------------------------
// Documents
// ---------------------------------------------------------------------------------------------------
const pageOf = (world, incident) => world.pages.find((page) => page.key === incident.page);

/** The file of the region, or of a month that has a page of its own: docs/world/JAPAN_2026-12.md */
const fileOf = (page, month) => (month ? page.file.replace(/\.md$/, `_${month}.md`) : page.file);

/** The pages of a region, newest first: [file, name, incidents]. The page of the region is always there. */
function pagesOf(world, page) {
  const incidents = newestFirst(world.incidents.filter((incident) => incident.page === page.key));
  return [...new Set([...incidents.map((incident) => ownMonth(page, incident)), ''])].map((month) => {
    const others = (page.months_with_own_page ?? []).filter((other) => other !== month && (other.startsWith(month) || isLaterDay(other, month)));
    return [
      fileOf(page, month),
      page.title_ko + (month && ` ${monthName(month)}`) + withoutMonths(others, month.slice(0, 4)),
      incidents.filter((incident) => ownMonth(page, incident) === month)];
  });
}

/** A link to one incident from a document in the folder `from`. */
function linkTo(world, incident, from = 'docs') {
  const page = pageOf(world, incident);
  return `[${linkText(incident.name_ko)}](${path.posix.relative(from, fileOf(page, ownMonth(page, incident)))}#${incident.id}) (${world.countries[incident.country]})`;
}

/** The original first, the Korean translation directly below it. */
const twoLanguages = (world, lang, orig, ko) => [
  `> **${world.languages[lang]}**<br>${md(orig)}`, '>', `> **한국어**<br>${md(ko)}`, ''];

function renderIncident(world, korea, incident) {
  const names = new Map(korea.problems.map((problem) => [problem.id, problem.name_ko]));
  const both = (name) => twoLanguages(world, incident.lang, incident[`${name}_orig`], incident[`${name}_ko`]);
  const type = incident.type === 'incident' ? '' : ` (${world.types[incident.type]})`;
  const nameAbroad = incident.org_ko.includes(incident.org_orig) ? '' : ` (${md(incident.org_orig)})`;
  const out = [`### ${anchor(incident.id)}${md(incident.name_ko)}${type}`, '', `**${md(incident.name_orig)}**`, '',
    `- **나라**: ${world.countries[incident.country]}`,
    `- **대상**: ${md(incident.org_ko)}${nameAbroad}`, `- **업종**: ${md(korea.sectors[incident.sector])}`,
    whenItWas(incident), '',
    '**무슨 일이 있었나**', '', ...both('summary'),
    '**규모**', '', ...both('scale'),
    '**원인**', ''];
  for (const cause of incident.causes) out.push(`- [${BASIS_LABEL[cause.basis]}] ${md(cause.cause_orig)}<br>${md(cause.cause_ko)}`);
  out.push('', '**처리와 대응**', '', ...both('response'));
  for (const quote of incident.quotes ?? []) {
    out.push(`**공식 문서의 원문** (${link(quote.publisher, quote.source_url)}, ${md(quote.free_text_reason)})`, '',
      ...twoLanguages(world, quote.lang ?? incident.lang, quote.text_orig, quote.text_ko));
  }
  if (incident.unknowns_ko.length) out.push(`- **모르는 것**: ${md(incident.unknowns_ko.join(' / '))}`);
  out.push(`- **배울 점**: ${md(incident.lesson_ko)}`,
    `- **문제와 대비책**: ${incident.problems.map((id) => `[${id} ${linkText(names.get(id))}](../${KOREA_MAP}#${id.toLowerCase()})`).join(', ')}`,
    `- **기사와 발표 원문**: ${incident.sources.map((source) => `${link(source.publisher, source.url)} ${[source.date, source.lang && world.languages[source.lang], !source.opened && '직접 열지 못함'].filter(Boolean).join(', ')}`).join(' · ')}`, '');
  return out;
}

function renderPage(world, korea, page, [file, name, incidents]) {
  const others = pagesOf(world, page).filter(([other]) => other !== file).map(([other, title]) => `[${linkText(title)}](${path.posix.basename(other)})`);
  const out = [generated(DATA), `# ${name}: 침해사고${file === page.file ? ' 2025~2026' : ''}`, '', rich(page.intro_ko), '',
    `사고 ${incidents.length}건을 최근에 알려진 것부터 적었습니다. 기준일은 ${world.as_of}입니다.${others.length ? ` 다른 기간: ${others.join(', ')}` : ''}`, '',
    `[전체 안내](../${path.posix.basename(DOC)}) · [문제와 대비책](../${KOREA_MAP}) · [문제별 목록](${BY_PROBLEM})`, '',
    ...[...world.reading_ko, FIRST_DAY, ...(incidents.some((incident) => incident.type === 'enforcement') ? [DECISION_DAY] : [])].map((text) => `- ${rich(text)}`), '',
    '<details><summary>이 문서의 사고 목록</summary>', '',
    ...incidents.map((incident) => `- ${incident.disclosed} [${linkText(incident.name_ko)}](#${incident.id}) (${world.countries[incident.country]})`), '', '</details>', ''];
  for (const incident of incidents) out.push(...renderIncident(world, korea, incident));
  return out.join('\n');
}

function renderRules(world) {
  const out = [generated(DATA), '# 해외 고객의 정보가 함께 유출됐을 때: 나라별 신고와 안내', '',
    '우리 회사의 사고로 다른 나라에 사는 고객도 피해를 볼 수 있습니다. 누구에게, 언제까지, 무엇을 알려야 하는지 나라별로 원문과 번역을 함께 적었습니다.', '',
    '> **법률 자문이 아닙니다.** 그 나라의 법이 우리 회사에 적용되는지는 사업장, 고객, 판매 방식에 따라 다릅니다. 아래는 어디부터 확인할지 알려 주는 안내입니다. 실제 사고에서는 원문과 그 나라 변호사의 의견을 확인하세요.', '',
    '- 한국의 신고와 통지 기한은 [법정 기한표](../CISO_PLAYBOOK_BILINGUAL.md#4-15-minute-incident-response-ir--72-hour-pipckisa-checklist)에 있습니다. 한국 기한이 먼저 끝나는 경우가 많습니다.',
    '- "원문 그대로"는 저작권이 없거나 다시 싣는 것이 허용된 법 조문과 미국 정부 문서를 그대로 옮긴 글입니다. "직접 쓴 요약"은 원문이 아니라 우리가 그 나라 말로 짧게 쓴 글입니다.',
    `- 기준일: ${world.as_of}`, '',
    '## 한눈에 보기', '', '| 나라 | 기관에 알리기 | 고객에게 알리기 | 우리에게 해당하나 |', '|---|---|---|---|'];
  for (const item of world.rules_overview) {
    out.push(`| [${world.countries[item.country]}](#${item.country.toLowerCase()}) | ${md(item.authority_deadline_ko)} | ${md(item.people_deadline_ko)} | ${md(item.applies_ko)} |`);
  }
  out.push('');
  for (const country of [...new Set(world.rules.map((rule) => rule.country))]) {
    const first = world.rules_overview.find((item) => item.country === country);
    out.push(`## ${anchor(country)}${world.countries[country]}`, '');
    if (first) out.push(`- **먼저 할 일**: ${md(first.first_step_ko)}`, `- **알리는 곳**: ${first.report_url ? link(first.authority_ko, first.report_url) : md(first.authority_ko)}`, '');
    for (const rule of world.rules.filter((item) => item.country === country)) {
      out.push(`### ${anchor(rule.id)}${md(rule.law_ko)} ${md(rule.article)}`, '', `**${md(rule.law_orig)}**`, '',
        `- **기한**: ${md(rule.deadline_ko)}`, `- **누가 해당하나**: ${md(rule.who_ko)}`,
        `- **어디에**: ${rule.report_url ? link(rule.authority_ko, rule.report_url) : md(rule.authority_ko)} (${md(rule.authority_orig)})`, '',
        `**${rule.verbatim ? '원문 그대로' : '직접 쓴 요약'}** (${link('출처', rule.source_url)}, ${md(rule.verbatim ? rule.free_text_reason : '원문은 출처에서 확인')}${rule.version ? `, ${md(rule.version)}` : ''})`, '',
        ...twoLanguages(world, rule.lang, rule.text_orig, rule.text_ko));
      if (rule.notes_ko) out.push(`- **주의할 점**: ${md(rule.notes_ko)}`, '');
    }
  }
  return out.join('\n');
}

function renderOverview(world, korea) {
  const name = (file) => path.posix.relative('docs', file);
  const byPage = world.pages.map((page) => [page, world.incidents.filter((incident) => incident.page === page.key)]);
  const has = (problem) => (incident) => incident.problems.includes(problem.id);
  const toProblem = (id) => `[${id}](${KOREA_MAP}#${id.toLowerCase()})`;
  const byCases = korea.problems.filter((problem) => world.incidents.some(has(problem)))
    .sort((a, b) => count(world.incidents, has(b)) - count(world.incidents, has(a)) || a.id.localeCompare(b.id));
  const out = [generated(DATA), `# ${world.title_ko}`, '',
    `일본을 비롯한 다른 나라의 사고 ${world.incidents.length}건을 모았습니다. 그 나라 말이나 영어로 쓴 요약 아래에 한국어 번역을 붙이고, 회사와 당국이 어떻게 처리했는지도 같은 방식으로 적었습니다. 막는 방법은 [문제와 대비책](${KOREA_MAP})에서 같은 번호로 찾을 수 있습니다.`, '',
    `- 기준일: ${world.as_of}`, `- 작성: ${world.written_by}`, ...world.reading_ko.map((text) => `- ${rich(text)}`), '',
    '> **English summary.** Publicly reported incidents outside Korea (2025–2026). Each entry has a short summary in the language of the country, written for this repository and not copied from any article, the Korean translation below it, how the organisation and the authorities responded, and links to the original sources. Official texts are quoted only when they are free of copyright.', '',
    '## 1. 나라별 문서', '', '| 문서 | 사고 | 나라 |', '|---|---:|---|'];
  for (const [page, incidents] of byPage) {
    const countries = [...new Set(incidents.map((incident) => world.countries[incident.country]))].sort((a, b) => a.localeCompare(b, 'ko'));
    out.push(`| ${pagesOf(world, page).map(([file, title]) => `[${linkText(title)}](${name(file)})`).join('<br>')} | ${incidents.length} | ${countries.join(', ')} |`);
  }
  out.push(`| [나라별 신고와 안내](${name(RULES_DOC)}) | | ${[...new Set(world.rules.map((rule) => world.countries[rule.country]))].join(', ')} |`, '',
    '## 2. 어떤 문제가 많았나', '',
    `| 문제 | ${world.pages.map((page) => md(page.short_ko ?? page.title_ko)).join(' | ')} | 해외 합계 | 한국 | 대비책 |`, `|---|${'---:|'.repeat(world.pages.length + 2)}---|`);
  for (const problem of byCases) {
    const numbers = byPage.map(([, incidents]) => count(incidents, has(problem)) || '');
    out.push(`| ${toProblem(problem.id)} ${md(problem.name_ko)} | ${numbers.join(' | ')} | ${count(world.incidents, has(problem))} | ${count(korea.incidents, has(problem))} | ${problem.status} |`);
  }
  out.push('', `문제마다 어떤 사고가 있었는지는 [문제별 목록](${name(`docs/world/${BY_PROBLEM}`)})에 있습니다.`, '', '숫자는 여기에 모은 사고만 센 것입니다. 나라마다 공개하는 정도가 달라, 어느 나라에 사고가 더 많은지는 이 표로 알 수 없습니다.', '');
  const byId = new Map(world.incidents.map((incident) => [incident.id, incident]));
  out.push('## 3. 해외 사고에서 배운 것', '');
  for (const finding of world.findings) {
    out.push(`- **${md(finding.what_ko)}** ${md(finding.why_ko)} 막는 방법: ${finding.problems.map(toProblem).join(', ')}<br>예: ${finding.incidents.map((id) => linkTo(world, byId.get(id))).join(', ')}`);
  }
  out.push('');
  out.push('## 4. 공식 통계와 지원 제도', '');
  world.statistics.forEach((item, index) => {
    const sameReport = (other) => other && other.url === item.url && other.name_orig === item.name_orig;
    if (!sameReport(world.statistics[index - 1])) {
      out.push(`### ${md(item.name_ko)} (${world.countries[item.country]}, ${md(item.period)})`, '', `**${md(item.name_orig)}**`, '');
    }
    out.push(...twoLanguages(world, item.lang, item.what_orig, item.what_ko));
    if (!sameReport(world.statistics[index + 1])) out.push(`출처: ${link(item.publisher, item.url)}`, '');
  });
  out.push('## 5. 조사한 방법과 빠진 것', '', ...world.coverage.limits_ko.map((text) => `- ${rich(text)}`),
    `- 쓴 검색어 ${world.coverage.searches.reduce((sum, item) => sum + item.queries.length, 0)}개는 데이터 파일의 \`coverage.searches\`에 모두 있습니다.`,
    ...renderWaiting(world.coverage.waiting_ko), '',
    `고칠 때는 [${path.posix.basename(DATA)}](${path.posix.basename(DATA)})만 고치고 \`node tools/incident_map.js --write\`를 실행합니다. 규칙은 [AGENTS.md](../AGENTS.md)에 있습니다.`, '');
  return out.join('\n');
}

const render = (world, korea) => [
  [DOC, renderOverview(world, korea)],
  ...world.pages.flatMap((page) => pagesOf(world, page).map((part) => [part[0], renderPage(world, korea, page, part)])),
  [`docs/world/${BY_PROBLEM}`, renderByProblem({
    data: DATA,
    title: '문제별 해외 사고',
    intro: `문제마다 관련된 해외 사고를 최근에 알려진 것부터 적었습니다. 한 사고에 문제가 여러 개이면 여러 번 나옵니다. 기준일은 ${world.as_of}입니다. [한국 사고의 문제별 목록](../korea/${BY_PROBLEM})`,
    problems: korea.problems,
    incidents: world.incidents,
    toIncident: (incident) => linkTo(world, incident, 'docs/world'),
  })],
  [RULES_DOC, renderRules(world)],
];

module.exports = { findProblems, render, linkTo, DATA, DOC, RULES_DOC };
