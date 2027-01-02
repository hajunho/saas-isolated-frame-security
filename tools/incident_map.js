'use strict';

/**
 * Keeps the map "incident -> what went wrong -> where the countermeasure is" honest.
 *
 * People (and AI models) edit three files: docs/KOREA_INCIDENTS_2025_2026.json holds the problems, the
 * countermeasures and the incidents in Korea, docs/WORLD_INCIDENTS_2025_2026.json the incidents in other
 * countries, docs/KOREA_DECISIONS_2025_2026.json the short list of official decisions. All Markdown files
 * about them are written by this tool.
 *
 *   node tools/incident_map.js --write   check the data and write the documents
 *   node tools/incident_map.js --check   check only; fails when a document is out of date (CI)
 *
 * It fails when a countermeasure points at a file or a name that no longer exists, when an incident has no
 * source or no problem type, and when a cause that nobody published is not marked as unknown.
 * Honest limit: it cannot tell whether a sentence is true. Compare it with the linked source.
 */

const fs = require('node:fs');
const path = require('node:path');
const {
  BASIS_LABEL, UNKNOWN_PROBLEM, nothingConfirmed, MAP_DOC, BY_PROBLEM, FIRST_YEAR, koreaPage, monthName, isLaterDay, withoutMonths, renderByProblem, renderWaiting, whenItWas, FIRST_DAY, isText, isHttps, existsExactly, parseData, createReport, md, rich, link, linkText, anchor, count, generated, newestFirst,
} = require('./incident_common');
const world = require('./incident_world');
const decisions = require('./incident_decisions');

const ROOT = path.join(__dirname, '..');
const DATA = 'docs/KOREA_INCIDENTS_2025_2026.json';
// bytes. GitHub shows a page without headings, tables and links when its HTML has more than 500 KiB (seen on 2027-01-02).
// The HTML of an incident page is up to 2.05 times as long as the Markdown. GitHub writes the whole address into every
// link, so that a page with little else than links grows to 2.18 times its length, and to 2.5 times at the address of a commit.
const MAX_PAGE = 240_000;
const MAX_LINKS_PAGE = 200_000;
const isLinksPage = (file) => file.endsWith(BY_PROBLEM) || [MAP_DOC, world.DOC].includes(file);

// ---------------------------------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------------------------------
/** A name of a function in JavaScript must still be defined there. Elsewhere the text must be there as a whole word. */
function isStillIn(text, symbol, file) {
  const plain = symbol.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const isName = /^[\w$]+$/.test(symbol) && file.endsWith('.js');
  const before = isName ? '(?:function\\*?|class|const|let)\\s+' : /^\w/.test(symbol) ? '(?<!\\w)' : '';
  return new RegExp(`${before}${plain}${/\w$/.test(symbol) ? '(?!\\w)' : ''}`).test(text);
}

/** Returns a list of everything that is wrong. An empty list means the data is usable. */
function findProblems(data, root = ROOT, now = Date.now()) {
  const { wrong, say, needText, unique, onlyKeys, checkAsOf, needKnown, checkOwnMonths, checkIncident, checkWaiting } = createReport();
  const problemIds = new Set(data.problems.map((problem) => problem.id));
  if (!problemIds.has(UNKNOWN_PROBLEM)) say('problems', `${UNKNOWN_PROBLEM} (the cause is not known) must stay in the list`);
  unique('problems', data.problems.map((problem) => problem.id));
  unique('incidents', data.incidents.map((incident) => incident.id));
  unique('incidents', data.incidents.map((incident) => incident.name_ko));
  needText('the data', data, ['title_ko', 'written_by']);
  checkAsOf('as_of', data.as_of, now);
  checkOwnMonths('incidents', data, data.incidents);

  for (const problem of data.problems) {
    const where = problem.id;
    const controls = Array.isArray(problem.controls) ? problem.controls : [];
    onlyKeys(where, problem, ['id', 'name_ko', 'what_ko', 'steps_ko', 'law', 'status', 'gap_ko', 'unknown_ko', 'controls']);
    if (!/^P\d{2}$/.test(problem.id)) say(where, 'an id looks like P01');
    needText(where, problem, ['name_ko', 'what_ko', 'gap_ko']);
    if (!problem.steps_ko?.length || !problem.steps_ko.every(isText)) say(where, 'needs first steps');
    if (!Object.hasOwn(data.status, problem.status)) say(where, `there is no status "${problem.status}"`);
    const claimsHelp = problem.status === '있음' || problem.status === '일부';
    if (!Array.isArray(problem.controls) || claimsHelp !== controls.length > 0) say(where, `status "${problem.status}" does not fit its controls`);
    if (problem.status === '모름' && !isText(problem.unknown_ko)) say(where, 'say what is not known');
    for (const law of problem.law ?? []) {
      needText(where, law, ['where_ko', 'what_ko']);
      if (!isHttps(law.url)) say(where, `not a plain https address: ${law.url}`);
    }
    for (const control of controls) {
      needText(where, control, ['path', 'symbol', 'does_ko']);
      if (!isText(control.path) || !isText(control.symbol)) continue;
      const file = path.resolve(root, control.path);
      if (path.relative(root, file).startsWith('..') || control.path.includes('\\')) {
        say(where, `"${control.path}" must be a path inside this repository, written with /`);
      } else if (!existsExactly(root, file) || !fs.statSync(file).isFile()) {
        say(where, `the file ${control.path} does not exist`);
      } else if (!isStillIn(fs.readFileSync(file, 'utf8'), control.symbol, control.path)) {
        say(where, `"${control.symbol}" is no longer in ${control.path}`);
      }
    }
  }

  for (const incident of data.incidents) {
    onlyKeys(incident.id, incident, ['id', 'type', 'name_ko', 'org_ko', 'sector', 'occurred', 'disclosed', 'summary_ko', 'scale_ko', 'causes', 'problems', 'outcome_ko', 'lesson_ko', 'unknowns_ko', 'sources']);
    needText(incident.id, incident, ['name_ko', 'org_ko', 'summary_ko', 'scale_ko', 'outcome_ko']);
    checkIncident(incident, { types: data.types, sectors: data.sectors, basis: data.basis, asOf: data.as_of, problemIds, causeKeys: ['cause_ko'] });
  }

  for (const step of data.start_here) {
    needText('start_here', step, ['do_ko', 'how_ko']);
    needKnown('start_here', step.problems, problemIds);
  }
  for (const rule of Object.values(data.rules).flat()) {
    needText('rules', rule, ['name_ko', 'what_ko', 'effective', 'publisher']);
    if (!isHttps(rule.url)) say('rules', `not a plain https address: ${rule.url}`);
  }
  for (const next of data.coverage.next_ko) if (!isText(next.what_ko) || !isHttps(next.url)) say('coverage.next_ko', `needs a text and a plain https address: ${next.url}`);
  checkWaiting(data.coverage.waiting_ko, data.as_of, data.incidents);
  return wrong;
}

// ---------------------------------------------------------------------------------------------------
// Documents
// ---------------------------------------------------------------------------------------------------
const shortName = (file) => (path.posix.basename(file) === 'README.md'
  ? file.split('/').slice(-2).join('/') : path.posix.basename(file)); // several folders have a README.md
const fileLink = (file) => `[\`${shortName(file)}\`](../${file})`;
const toProblem = (id, file = '') => `[${id}](${file}#${id.toLowerCase()})`;
/** A link to one incident in Korea from a document in the folder `from`. */
const toIncident = (data, incident, from) => `[${linkText(incident.name_ko)}](${path.posix.relative(from, koreaPage(data, incident))}#${incident.id})`;
/** The pages of the list, newest first: [file, name, how many became known then, incidents]. */
function koreaPages(data) {
  const incidents = newestFirst(data.incidents);
  return [...new Set(incidents.map((incident) => koreaPage(data, incident)))].map((file) => {
    const list = incidents.filter((incident) => koreaPage(data, incident) === file);
    const when = path.posix.basename(file, '.md'); // 2026 or 2026-12 or 2026-12-16
    const until = when === String(FIRST_YEAR) ? '까지' : '';
    const others = (data.months_with_own_page ?? []).filter((month) => month !== when && (month.startsWith(when) || (until && month < when) || isLaterDay(month, when)));
    const name = (when.length > 4 ? monthName(when) : `${when}년${until}`) + withoutMonths(others, when.slice(0, 4));
    return [file, name, `${name}${until || when.length > 7 ? '' : '에'} 알려진 ${list.length}건`, list];
  });
}
function renderMap(data, abroad, official) {
  const { incidents, problems } = data;
  const withProblem = (list) => (problem) => newestFirst(list.filter((incident) => incident.problems.includes(problem.id)));
  const cases = withProblem(incidents);
  const casesAbroad = withProblem(abroad.incidents);
  const known = problems.filter((problem) => problem.id !== UNKNOWN_PROBLEM);
  const byCases = [...known].sort((a, b) => cases(b).length - cases(a).length || casesAbroad(b).length - casesAbroad(a).length || a.id.localeCompare(b.id));
  const byType = Object.entries(data.types)
    .map(([type, label]) => [label, count(incidents, (incident) => incident.type === type)])
    .filter(([, number]) => number > 0).map(([label, number]) => `${label} ${number}건`).join(', ');
  const unknown = problems.find((problem) => problem.id === UNKNOWN_PROBLEM);
  const ruleTable = (rules, when) => [`| 내용 | ${when} | 설명 | 출처 |`, '|---|---|---|---|',
    ...rules.map((rule) => `| ${md(rule.name_ko)} | ${md(rule.effective)} | ${md(rule.what_ko)} | ${link(rule.publisher, rule.url)} |`)];

  const out = [generated(DATA), `# ${data.title_ko}`, '',
    `최근 한국에서 알려진 사고 ${incidents.length}건(${byType})에서 **무엇이 잘못됐는지** 모으고, 그 문제를 줄이는 코드와 문서가 **이 저장소의 어디에 있는지** 연결했습니다. 대비책이 모자라면 모자란다고, 모르면 모른다고 적었습니다.`, '',
    `- 기준일: ${data.as_of}`,
    `- 사고 하나하나의 내용과 출처: ${koreaPages(data).map(([file, , title]) => `[${title}](${path.posix.relative('docs', file)})`).join(', ')}, [문제별 목록](korea/${BY_PROBLEM})`,
    `- 당국이 조사해 처분한 결정 ${official.decisions.length}건: [개인정보보호위원회 결정 목록](${path.posix.basename(decisions.DOC)}). 한 줄씩 적었습니다.`,
    `- 다른 나라의 사고 ${abroad.incidents.length}건: [원어 요약과 한국어 번역](${path.posix.basename(world.DOC)}). 세 목록은 같은 문제 번호를 씁니다.`,
    `- 작성: ${data.written_by}`,
    `- **대비책이 "있음"이라는 말은 그 사고를 막을 수 있었다는 뜻이 아닙니다.** 같은 종류의 문제를 줄이는 코드나 문서가 여기에 있다는 뜻입니다.`,
    '- 사실과 다른 내용이 있으면 [GitHub의 이슈](https://github.com/hajunho/saas-isolated-frame-security/issues)(누구나 읽는 글)로 알려 주세요. 출처를 확인해 고칩니다.', '',
    '> **English summary.** This page maps publicly reported security incidents in Korea (2025–2026) to what went wrong and to the code or template in this repository that addresses it. Every incident lists its sources and whether each cause was confirmed by the authorities, stated by the company, only reported, or only claimed. Where there is no good answer, the page says so. The data is in '
      + `[${path.posix.basename(DATA)}](${path.posix.basename(DATA)}).`, '',
    '## 1. 작은 회사가 먼저 할 일', '',
    '보안 담당자가 없어도 위에서부터 하나씩 하면 됩니다. 한국 사고 목록에서 자주 나온 문제와 바로 할 수 있는 일을 기준으로 골랐습니다.', ''];
  data.start_here.forEach((step, index) => {
    out.push(`${index + 1}. **${md(step.do_ko)}** (${step.problems.map((id) => toProblem(id)).join(', ')})<br>${rich(step.how_ko)}`);
  });

  out.push('', '## 2. 문제와 대비책 한눈에 보기', '',
    '한국에서 사고가 많은 문제부터 적었습니다. 한 사고에 문제가 여러 개일 수 있어 합계는 사고 수보다 많습니다. "결정"은 개인정보보호위원회가 조사해 처분한 결정의 수이며, 한국 사고와 일부 겹칩니다.', '',
    '| 문제 | 한국 | 해외 | 결정 | 대비책 | 어디에 있나 |', '|---|---:|---:|---:|---|---|');
  const decided = (problem) => count(official.decisions, decisions.has(problem));
  for (const problem of byCases) {
    const files = [...new Set(problem.controls.map((control) => control.path))].map(fileLink).join('<br>') || '없음'; // side by side they would squeeze the other columns
    out.push(`| ${toProblem(problem.id)} ${md(problem.name_ko)} | ${cases(problem).length} | ${casesAbroad(problem).length} | ${decided(problem)} | ${problem.status} | ${files} |`);
  }
  out.push(`| ${toProblem(unknown.id)} ${md(unknown.name_ko)} | ${cases(unknown).length} | ${casesAbroad(unknown).length} | ${decided(unknown)} | ${unknown.status} | 원인을 모르므로 적을 수 없음 |`, '',
    `${unknown.id}에는 들어온 길처럼 원인의 일부만 모르는 사고도 들어 있습니다. 확인된 원인이 하나도 없는 사고는 한국 ${count(incidents, nothingConfirmed)}건, 해외 ${count(abroad.incidents, nothingConfirmed)}건입니다.`, '');
  for (const [status, meaning] of Object.entries(data.status)) out.push(`- **${status}**: ${rich(meaning)}`);

  out.push('', '### 업종별로 많았던 문제', '',
    '우리와 비슷한 회사에서 많았던 문제부터 확인하세요. 한국과 해외의 사고를 합쳐 가장 많은 세 가지를 적었습니다.', '',
    '| 업종 | 한국 | 해외 | 많았던 문제 |', '|---|---:|---:|---|');
  for (const [sector, label] of Object.entries(data.sectors)) {
    const here = incidents.filter((incident) => incident.sector === sector);
    const elsewhere = abroad.incidents.filter((incident) => incident.sector === sector);
    const numberOf = (problem) => count([...here, ...elsewhere], (incident) => incident.problems.includes(problem.id));
    const most = [...known].sort((a, b) => numberOf(b) - numberOf(a) || a.id.localeCompare(b.id)).slice(0, 3).filter(numberOf);
    out.push(`| ${md(label)} | ${here.length} | ${elsewhere.length} | ${most.map((problem) => `${toProblem(problem.id)} ${md(problem.name_ko)} ${numberOf(problem)}건`).join(', ')} |`);
  }

  out.push('', '## 3. 문제별 설명', '');
  for (const problem of problems) {
    const list = cases(problem);
    out.push(`### ${anchor(problem.id)}${problem.id} ${md(problem.name_ko)}`, '', rich(problem.what_ko), '', '**먼저 할 일**', '');
    for (const step of problem.steps_ko) out.push(`- ${rich(step)}`);
    if (problem.law?.length) out.push('', '**법이 이미 요구하는 것**', '');
    for (const law of problem.law ?? []) out.push(`- ${link(law.where_ko, law.url)}: ${md(law.what_ko)}`);
    out.push('', `**이 저장소의 대비책: ${problem.status}**`, '');
    for (const control of problem.controls) out.push(`- ${fileLink(control.path)} \`${control.symbol}\`: ${rich(control.does_ko)}`);
    out.push(`- 모자란 점: ${rich(problem.gap_ko)}`);
    if (problem.unknown_ko) out.push(`- **Opus 5.6도 모르는 것:** ${rich(problem.unknown_ko)}`);
    const toList = (folder, label, number) => (number ? `[${label} ${number}건](${folder}/${BY_PROBLEM}#${problem.id.toLowerCase()})` : '');
    const related = [toList('korea', '한국', list.length), toList('world', '해외', casesAbroad(problem).length), decisions.linkTo(official, problem)].filter(Boolean);
    if (related.length) out.push('', `**관련 사고**: ${related.join(', ')}${list.length ? '. 최근에 한국에서 알려진 사고:' : ''}`, '');
    for (const incident of list.slice(0, 3)) out.push(`- ${incident.disclosed} ${toIncident(data, incident, 'docs')}`);
    out.push('');
  }

  out.push('## 4. 숫자로 보기', '', ...ruleTable(data.rules.statistics, '기간'), '',
    '## 5. 바뀐 법과 지원', '',
    '신고와 통지 기한은 [법정 기한표](CISO_PLAYBOOK_BILINGUAL.md#4-15-minute-incident-response-ir--72-hour-pipckisa-checklist)에 법 조문과 함께 정리했습니다. 이 문서는 법률 자문이 아닙니다.', '',
    ...ruleTable([...data.rules.laws, ...data.rules.support], '시행 또는 보도'), '',
    '## 6. Opus 5.6도 모르는 것', '',
    '다음 사람이나 다음 모델이 답을 찾으면 고쳐 주세요.', '');
  for (const problem of problems) if (problem.unknown_ko) out.push(`- ${toProblem(problem.id)} ${rich(problem.unknown_ko)}`);

  out.push('', '## 7. 조사한 방법과 빠진 것', '', `${rich(data.coverage.period_ko)} 검색한 날은 ${rich(data.coverage.searched_at)}입니다. 쓴 검색어 ${data.coverage.searches.reduce((sum, item) => sum + item.queries.length, 0)}개는 데이터 파일의 \`coverage.searches\`에 모두 있습니다.`, '');
  for (const limit of data.coverage.limits_ko) out.push(`- ${rich(limit)}`);
  out.push('', '**이어서 찾을 곳**', '');
  for (const next of data.coverage.next_ko) out.push(`- ${rich(next.what_ko)} ${link(new URL(next.url).hostname, next.url)}`);
  out.push(...renderWaiting(data.coverage.waiting_ko));

  out.push('', '## 8. 고치는 방법', '',
    `1. [${path.posix.basename(DATA)}](${path.posix.basename(DATA)})만 고칩니다. 이 문서와 사고 목록은 자동으로 만들어집니다.`,
    '2. `node tools/incident_map.js --write`를 실행합니다. 출처가 없거나 대비책 파일이 사라졌으면 오류로 알려 줍니다.',
    '3. 규칙은 [AGENTS.md](../AGENTS.md)에 있습니다.', '');
  return out.join('\n');
}

/** One page for every year (or month), and one with the incidents of every problem: [[file, text], ...] */
function renderLists(data) {
  const pages = koreaPages(data);
  const byProblem = renderByProblem({
    data: DATA,
    title: '문제별 한국 사고',
    intro: `문제마다 관련된 한국 사고를 최근에 알려진 것부터 적었습니다. 한 사고에 문제가 여러 개이면 여러 번 나옵니다. 기준일은 ${data.as_of}입니다. [해외 사고의 문제별 목록](../world/${BY_PROBLEM})`,
    problems: data.problems,
    incidents: data.incidents,
    toIncident: (incident) => toIncident(data, incident, 'docs/korea'),
  });
  return [...pages.map((page) => [page[0], renderList(data, page, pages)]), [`docs/korea/${BY_PROBLEM}`, byProblem]];
}

function renderList(data, [file, , title, incidents], pages) {
  const names = new Map(data.problems.map((problem) => [problem.id, problem.name_ko]));
  const toMap = path.posix.relative(path.posix.dirname(file), MAP_DOC);
  const others = pages.filter(([other]) => other !== file).map(([other, name]) => `[${name}](${path.posix.basename(other)})`);
  const out = [generated(DATA), `# 한국 사고 목록: ${title}`, '',
    `[문제와 대비책](${toMap})의 근거가 되는 사고입니다. 최근에 알려진 것부터 적었습니다. 기준일은 ${data.as_of}입니다.${others.length ? ` 다른 기간: ${others.join(', ')}.` : ''} [문제별 목록](${BY_PROBLEM})도 있습니다.`, '',
    '원인 앞의 말은 누가 밝혔는지를 뜻합니다.', ''];
  for (const [basis, meaning] of Object.entries(data.basis)) out.push(`- **${BASIS_LABEL[basis]}**: ${rich(meaning)}`);
  out.push('', FIRST_DAY, '', '조사 중인 사고는 원인과 규모가 바뀔 수 있습니다. 인용하기 전에 출처를 직접 확인하세요. 사실과 다른 내용은 [GitHub의 이슈](https://github.com/hajunho/saas-isolated-frame-security/issues)(누구나 읽는 글)로 알려 주세요.', '');

  let month = '';
  for (const incident of incidents) {
    if (incident.disclosed.slice(0, 7) !== month) {
      month = incident.disclosed.slice(0, 7);
      out.push(`## ${month.slice(0, 4)}년 ${Number(month.slice(5))}월`, '');
    }
    const type = incident.type === 'incident' ? '' : ` (${data.types[incident.type]})`;
    out.push(`### ${anchor(incident.id)}${md(incident.name_ko)}${type}`, '', md(incident.summary_ko), '',
      `- **대상**: ${md(incident.org_ko)}`, `- **업종**: ${md(data.sectors[incident.sector])}`,
      whenItWas(incident),
      `- **규모**: ${md(incident.scale_ko)}`, '- **원인**');
    for (const cause of incident.causes) out.push(`  - [${BASIS_LABEL[cause.basis]}] ${md(cause.cause_ko)}`);
    out.push(`- **결과**: ${md(incident.outcome_ko)}`);
    if (incident.unknowns_ko.length) out.push(`- **모르는 것**: ${md(incident.unknowns_ko.join(' / '))}`);
    out.push(`- **배울 점**: ${md(incident.lesson_ko)}`,
      `- **문제와 대비책**: ${incident.problems.map((id) => `[${id} ${linkText(names.get(id))}](${toMap}#${id.toLowerCase()})`).join(', ')}`,
      `- **출처**: ${incident.sources.map((source) => link(`${source.publisher}${source.date ? ` ${source.date}` : ''}`, source.url)).join(', ')}`, '');
  }
  return out.join('\n');
}

// ---------------------------------------------------------------------------------------------------
/** What helps against a page that is too large. In the data only the lists of incidents can be split. */
function howToSplit(file) {
  const [, month, day] = /(\d{4}-\d{2})(-\d{2})?\.md$/.exec(file) ?? [];
  if (month) return `Add ${day ? 'a later day of this month' : `a day such as "${month}-16" (an earlier one if the month is split already)`} to "months_with_own_page". Then the rest of the month gets a page of its own (see AGENTS.md).`;
  if (/^docs\/(?:korea\/\d{4}|world\/(?!RULES|BY_PROBLEM)[A-Z_]+)\.md$/.test(file)) return 'Add its longest month to "months_with_own_page" (see AGENTS.md).';
  return 'No setting helps here: make the texts shorter, or change the tool so that it writes two pages.';
}

function main(argv, root = ROOT) {
  const mode = argv[0];
  if (argv.length !== 1 || !['--write', '--check'].includes(mode)) {
    console.error('Usage: node tools/incident_map.js --write | --check');
    return 2;
  }
  const read = (file) => parseData(file, fs.readFileSync(path.join(root, file), 'utf8'));
  let data;
  let abroad;
  let official;
  try {
    [data, abroad, official] = [read(DATA), read(world.DATA), read(decisions.DATA)];
  } catch (e) {
    console.error(e.message);
    return 1;
  }
  const wrong = [...findProblems(data, root), ...world.findProblems(abroad, data), ...decisions.findProblems(official, data)];
  if (wrong.length === 0) {
    const documents = [[MAP_DOC, renderMap(data, abroad, official)], ...renderLists(data), [decisions.DOC, decisions.render(official, data)], ...world.render(abroad, data)];
    for (const folder of ['docs/korea', 'docs/world']) {
      for (const name of fs.existsSync(path.join(root, folder)) ? fs.readdirSync(path.join(root, folder)) : []) {
        if (!documents.some(([file]) => file === `${folder}/${name}`)) wrong.push(`${folder}/${name} is not written by this tool (any more). Delete it.`);
      }
    }
    for (const [file, text] of documents) {
      const size = Buffer.byteLength(text), limit = isLinksPage(file) ? MAX_LINKS_PAGE : MAX_PAGE;
      if (size > limit) wrong.push(`${file} has ${size} bytes. Above about ${limit} bytes GitHub shows such a page without headings, tables and links. ${howToSplit(file)}`);
      const target = path.join(root, file);
      const old = fs.existsSync(target) ? fs.readFileSync(target, 'utf8').replace(/\r\n/g, '\n') : null;
      if (old === text) continue;
      if (mode === '--write') {
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, text);
      } else wrong.push(`${file} is out of date. Run: node tools/incident_map.js --write`);
    }
  }
  for (const line of wrong) console.error(line);
  if (wrong.length) return 1;
  console.log(`${data.incidents.length} incidents in Korea, ${abroad.incidents.length} elsewhere, ${official.decisions.length} official decisions, ${data.problems.length} problems: OK`);
  return 0;
}

module.exports = { findProblems, renderMap, renderLists, main, DATA, MAP_DOC };

if (require.main === module) process.exitCode = main(process.argv.slice(2));
