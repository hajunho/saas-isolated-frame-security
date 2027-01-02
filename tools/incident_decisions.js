'use strict';

/**
 * Checks docs/KOREA_DECISIONS_2025_2026.json and writes a short list of decisions of the privacy commission
 * of Korea about leaks. Their causes are confirmed, which is rare for an incident that is only in the news.
 * Started by incident_map.js.
 */

const path = require('node:path');
const { UNKNOWN_PROBLEM, MAP_DOC, koreaPage, isText, isDay, isHttps, createReport, md, rich, link, linkText, anchor, count, generated } = require('./incident_common');

const DATA = 'docs/KOREA_DECISIONS_2025_2026.json';
const DOC = 'docs/KOREA_DECISIONS_2025_2026.md';
const KOREA_MAP = path.posix.basename(MAP_DOC);
const MAX_TEXT = 200; // characters: one cell of a table

function findProblems(official, korea, now = Date.now()) {
  const { wrong, say, needText, unique, onlyKeys, checkAsOf, needKnown } = createReport();
  const problemIds = new Set(korea.problems.map((problem) => problem.id));
  const incidentIds = new Set(korea.incidents.map((incident) => incident.id));
  needText('the data of the decisions', official, ['title_ko', 'written_by']);
  checkAsOf('decisions as_of', official.as_of, now);
  unique('decisions', official.decisions.map((item) => item.no));
  for (const text of [...official.reading_ko, ...official.learned_ko, ...official.limits_ko]) if (!isText(text)) say('decisions', 'an empty text');
  for (const item of official.decisions) {
    const where = item.no;
    onlyKeys(where, item, ['no', 'decided', 'org_ko', 'business_ko', 'sector', 'occurred', 'people_ko', 'what_ko', 'problems', 'sanction_ko', 'url', 'incident']);
    if (!/^제\d{4}-\d{3}-\d{2,3}호$/.test(item.no)) say(where, 'a number looks like 제2025-008-024호');
    needText(where, item, ['business_ko', 'occurred', 'people_ko', 'what_ko', 'sanction_ko']);
    if (item.org_ko !== null && !isText(item.org_ko)) say(where, '"org_ko" must be a name, or null for the business of one person, who is not named here');
    if (!isDay(item.decided) || item.decided.length !== 10) say(where, '"decided" must be 2026-05-31');
    else if (item.decided > official.as_of) say(where, '"decided" is later than "as_of"');
    if ((item.what_ko ?? '').length > MAX_TEXT) say(where, `"what_ko" has more than ${MAX_TEXT} characters`);
    if (!Object.hasOwn(korea.sectors, item.sector)) say(where, `there is no kind of business "${item.sector}"`);
    if (!isHttps(item.url)) say(where, `not a plain https address: ${item.url}`);
    needKnown(where, item.problems, problemIds);
    if (item.incident !== undefined && !incidentIds.has(item.incident)) say(where, `there is no incident "${item.incident}" in Korea`);
  }
  return wrong;
}

const has = (problem) => (item) => item.problems.includes(problem.id);
const isMain = (problem) => (item) => item.problems[0] === problem.id; // it stands under the heading of its first problem

/** A link from a document in docs/ to the decisions about one problem: to its heading, or to its line in the first table. */
function linkTo(official, problem) {
  const number = count(official.decisions, has(problem));
  return number ? `[개인정보보호위원회 결정 ${number}건](${path.posix.basename(DOC)}#${problem.id.toLowerCase()})` : '';
}

function render(official, korea) {
  const { decisions } = official;
  const toProblem = (id) => `[${id}](${KOREA_MAP}#${id.toLowerCase()})`;
  const byCases = korea.problems.filter((problem) => decisions.some(has(problem)))
    .sort((a, b) => count(decisions, has(b)) - count(decisions, has(a)) || a.id.localeCompare(b.id));
  const days = decisions.map((item) => item.decided).sort();
  const toIncident = (id) => `${path.posix.relative('docs', koreaPage(korea, korea.incidents.find((incident) => incident.id === id)))}#${id}`;
  const out = [generated(DATA), `# ${official.title_ko}`, '',
    `기사로 알려진 사고는 원인이 확실하지 않을 때가 많습니다. 여기에는 개인정보보호위원회(개인정보위)가 **직접 조사해 처분한** 결정 ${decisions.length}건을 한 줄씩 적었습니다. 결정한 날은 ${days[0]}부터 ${days.at(-1)}까지입니다.`, '',
    `- 기준일: ${official.as_of}`, `- 작성: ${official.written_by}`,
    `- 막는 방법은 [문제와 대비책](${KOREA_MAP})에서 같은 번호로 찾습니다. 기사와 공지로 알려진 사고의 목록도 그 문서에 연결되어 있습니다.`,
    ...official.reading_ko.map((text) => `- ${rich(text)}`), '',
    `> **English summary.** Decisions of the Personal Information Protection Commission of Korea about leaks, one line each: what went wrong according to the decision, how many people were affected, and the penalty. The numbers P01 to ${korea.problems.filter((problem) => problem.id !== UNKNOWN_PROBLEM).at(-1).id} lead to the countermeasures in this repository.`, '',
    '## 1. 무엇이 많았나', '', '한 결정에 문제가 여러 개일 수 있어 합계는 결정 수보다 많습니다. 한 문제의 결정을 모두 보려면 브라우저의 찾기(Ctrl+F)에 그 번호를 넣습니다.', '',
    '| 문제 | 결정 | 이 저장소의 대비책 |', '|---|---:|---|'];
  for (const problem of byCases) {
    const place = decisions.some(isMain(problem)) ? '' : anchor(problem.id); // it has no heading below
    out.push(`| ${place}${toProblem(problem.id)} ${md(problem.name_ko)} | ${count(decisions, has(problem))} | ${problem.status} |`);
  }
  out.push('', '**이 숫자에서 배울 것**', '', ...official.learned_ko.map((text) => `- ${rich(text)}`), '', '## 2. 문제별 결정', '', '가장 큰 원인 아래에 한 번씩만 적었습니다. 다른 문제도 있었으면 "함께 볼 것"에 번호가 있습니다.', '');
  const byMain = korea.problems.filter((problem) => decisions.some(isMain(problem)))
    .sort((a, b) => count(decisions, isMain(b)) - count(decisions, isMain(a)) || a.id.localeCompare(b.id));
  for (const problem of byMain) {
    const list = decisions.filter(isMain(problem)).sort((a, b) => (a.decided === b.decided ? a.no.localeCompare(b.no) : (a.decided < b.decided ? 1 : -1)));
    const all = count(decisions, has(problem));
    const elsewhere = all > list.length ? `. 다른 제목 아래에 적은 결정까지 세면 ${all}건입니다. 브라우저의 찾기(Ctrl+F)에 이 번호를 넣으면 모두 나옵니다.` : '';
    out.push(`### ${anchor(problem.id)}${problem.id} ${md(problem.name_ko)}: ${list.length}건`, '', `막는 방법: ${toProblem(problem.id)}${elsewhere}`, '',
      '| 결정 | 누구 | 무엇이 잘못됐나 | 언제, 얼마나 | 처분 |', '|---|---|---|---|---|');
    for (const item of list) {
      const name = item.org_ko === null ? '개인사업자' : item.incident ? `[${linkText(item.org_ko)}](${toIncident(item.incident)})` : md(item.org_ko);
      const others = item.problems.slice(1).map(toProblem).join(', ');
      out.push(`| ${item.decided}<br>${link(item.no, item.url)} | ${name}<br>(${md(item.business_ko)}) | ${md(item.what_ko)}${others ? `<br>함께 볼 것: ${others}` : ''} | ${md(item.occurred)}<br>${md(item.people_ko)} | ${md(item.sanction_ko)} |`);
    }
    out.push('');
  }
  out.push('## 3. 고른 방법과 빠진 것', '', ...official.limits_ko.map((text) => `- ${rich(text)}`), '',
    `고칠 때는 [${path.posix.basename(DATA)}](${path.posix.basename(DATA)})만 고치고 \`node tools/incident_map.js --write\`를 실행합니다. 규칙은 [AGENTS.md](../AGENTS.md)에 있습니다.`, '');
  return out.join('\n');
}

module.exports = { findProblems, render, linkTo, has, DATA, DOC };
