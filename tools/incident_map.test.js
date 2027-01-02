'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { findProblems, renderMap, renderLists, main, DATA, MAP_DOC } = require('./incident_map');
const world = require('./incident_world');
const decisions = require('./incident_decisions');

/** A small valid example. Every test changes one thing in it. */
function example() {
  return {
    title_ko: '제목', as_of: '2027-01-02', written_by: '작성자',
    basis: { official: '당국이 밝힘', company: '회사가 밝힘', reported: '보도', claimed: '주장', unknown: '모름' },
    types: { incident: '사고', claim: '주장만 있음' }, sectors: { shop: '쇼핑몰', school: '학교' },
    status: { 있음: '있다', 일부: '모자란다', 없음: '없다', 모름: '모른다' },
    start_here: [{ do_ko: '확인한다', how_ko: '이렇게 한다.', problems: ['P01'] }],
    problems: [
      { id: 'P01', name_ko: '조회 기능', what_ko: '설명.', steps_ko: ['먼저 한다.'], status: '있음',
        controls: [{ path: 'src/gate.js', symbol: 'createGate', does_ko: '주인을 확인한다' }], gap_ko: '모자란 점.', unknown_ko: '' },
      { id: 'P99', name_ko: '원인 모름', what_ko: '설명.', steps_ko: ['고친다.'], status: '모름', controls: [], gap_ko: '모름.', unknown_ko: '무엇으로 막을지.' },
    ],
    incidents: [{
      id: 'shop-2026-order', type: 'incident', name_ko: '가게 주문 노출', org_ko: '가게', sector: 'shop', occurred: '2026-04', disclosed: '2026-05-01',
      summary_ko: '주문이 보였다.', scale_ko: '10명.', causes: [{ cause_ko: '주인 확인 누락', basis: 'official' }], problems: ['P01'],
      outcome_ko: '과태료.', lesson_ko: '확인한다.', unknowns_ko: [],
      sources: [{ publisher: '신문', url: 'https://news.example.com/1', date: '2026-05-01', kind: 'news' }],
    }],
    rules: { statistics: [], laws: [], support: [] },
    coverage: { period_ko: '2026년.', searched_at: '2027-01-02', limits_ko: ['일부만 봤다.'], next_ko: [], waiting_ko: [], searches: [{ topic: 'a', queries: ['b', 'c'] }] },
  };
}

/** A small valid example of the overseas data. */
function abroadExample() {
  return {
    title_ko: '해외 사고', as_of: '2027-01-02', written_by: '작성자', reading_ko: ['읽는 법.'], findings: [{ what_ko: '확인이 먼저다.', why_ko: '주문이 보였다.', problems: ['P01'], incidents: ['shop-2026-jp'] }],
    countries: { JP: '일본', US: '미국' }, languages: { ja: '일본어', en: '영어' }, types: { incident: '사고', enforcement: '당국의 처분' },
    pages: [{ key: 'japan', file: 'docs/world/JAPAN.md', title_ko: '일본', intro_ko: '소개.' }, { key: 'us', file: 'docs/world/US.md', title_ko: '미국', intro_ko: '소개.' }],
    incidents: [{
      id: 'shop-2026-jp', page: 'japan', country: 'JP', lang: 'ja', type: 'incident', sector: 'shop', name_orig: '店舗の情報漏えい', name_ko: '가게 정보 유출', org_orig: '店舗', org_ko: '가게',
      occurred: '2026-04', disclosed: '2026-05-01', summary_orig: '注文が見えた。', summary_ko: '주문이 보였다.', scale_orig: '10人。', scale_ko: '10명.',
      causes: [{ cause_orig: '確認の漏れ。', cause_ko: '확인 누락.', basis: 'company' }], response_orig: '店舗は謝罪した。', response_ko: '가게는 사과했다.',
      quotes: [{ text_orig: 'Report it.', text_ko: '신고하라.', lang: 'en', publisher: 'CISA', source_url: 'https://www.example.gov/1', free_text_reason: '미국 정부 저작물' }],
      problems: ['P01'], unknowns_ko: [], lesson_ko: '확인한다.', sources: [{ publisher: '新聞', url: 'https://news.example.jp/1', date: '2026-05-01', lang: 'ja', kind: 'news', opened: true }, { publisher: '店舗', url: 'https://shop.example.jp/1', kind: 'company', opened: false }],
    }],
    rules: [{ id: 'jp-report', country: 'JP', lang: 'ja', law_orig: '個人情報保護法', law_ko: '개인정보보호법', article: '第26条', text_orig: '報告しなければならない。', text_ko: '보고해야 한다.',
      verbatim: true, free_text_reason: '법 조문', deadline_ko: '3~5일', who_ko: '일본 고객이 있는 회사', authority_orig: '委員会', authority_ko: '위원회', source_url: 'https://law.example.jp/1' }],
    rules_overview: [{ country: 'JP', applies_ko: '일본 고객이 있으면.', authority_deadline_ko: '3~5일', people_deadline_ko: '빨리', first_step_ko: '위원회에 보고한다.', authority_ko: '위원회', report_url: 'https://report.example.jp/', rule_ids: ['jp-report'] }],
    statistics: [{ country: 'JP', lang: 'ja', name_orig: '件数', name_ko: '건수', what_orig: '十件。', what_ko: '열 건.', period: '2025년', publisher: '警察庁', url: 'https://police.example.jp/1' }],
    coverage: { limits_ko: ['일부만 봤다.'], waiting_ko: [], searches: [{ topic: 'a', queries: ['b'] }] },
  };
}

/** A small valid example of the official decisions. */
function officialExample() {
  return {
    title_ko: '결정 목록', as_of: '2027-01-02', written_by: '작성자', reading_ko: ['읽는 법.'], learned_ko: ['늦게 알린 곳이 많다.'], limits_ko: ['일부만 봤다.'],
    decisions: [
      { no: '제2026-001-002호', decided: '2026-06-10', org_ko: '가게', business_ko: '쇼핑몰', sector: 'shop', occurred: '2026-04', people_ko: '10명', what_ko: '주인을 확인하지 않았다.',
        problems: ['P01'], sanction_ko: '과태료 300만 원', url: 'https://www.example.go.kr/view.do?id=2026-0002', incident: 'shop-2026-order' },
      { no: '제2026-003-004호', decided: '2026-07-10', org_ko: null, business_ko: '학원', sector: 'school', occurred: '결정문에 가려져 있음', people_ko: '약 20명', what_ko: '원인은 밝혀지지 않았다.',
        problems: ['P99', 'P01'], sanction_ko: '과태료 100만 원', url: 'https://www.example.go.kr/view.do?id=2026-0004' },
    ],
  };
}

const listOf = (data) => renderLists(data)[0][1];
const mapOf = (data = example(), abroad = abroadExample(), official = officialExample()) => renderMap(data, abroad, official);

function project(data = example(), abroad = abroadExample(), official = officialExample()) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'incident-map-'));
  fs.mkdirSync(path.join(root, 'src'));
  fs.mkdirSync(path.join(root, 'docs'));
  fs.writeFileSync(path.join(root, 'src/gate.js'), 'function createGate() {}\n');
  fs.writeFileSync(path.join(root, DATA), JSON.stringify(data));
  fs.writeFileSync(path.join(root, world.DATA), JSON.stringify(abroad));
  fs.writeFileSync(path.join(root, decisions.DATA), JSON.stringify(official));
  return root;
}

const root = project();
test.after(() => fs.rmSync(root, { recursive: true, force: true }));

function problemsAfter(change) {
  const data = example();
  change(data);
  return findProblems(data, root).join('\n');
}

test('accepts the valid example', () => {
  assert.equal(problemsAfter(() => {}), '');
});

test('a countermeasure must still be where the document says it is', () => {
  const control = (data) => data.problems[0].controls[0];
  assert.match(problemsAfter((data) => { control(data).path = 'src/gone.js'; }), /does not exist/);
  assert.match(problemsAfter((data) => { control(data).path = 'src'; }), /does not exist/);
  assert.match(problemsAfter((data) => { control(data).symbol = 'createOldGate'; }), /no longer in src\/gate\.js/);
  assert.match(problemsAfter((data) => { control(data).path = '../outside.js'; }), /inside this repository/);
});

test('a renamed function is noticed, also when the old name is part of the new one or left in a comment', () => {
  const after = (code, symbol = 'createGate', name = 'gate.js') => {
    fs.writeFileSync(path.join(root, 'src', name), code);
    return problemsAfter((data) => Object.assign(data.problems[0].controls[0], { path: `src/${name}`, symbol }));
  };
  assert.match(after('function createGateV2() {}\n'), /no longer in/);
  assert.match(after('// createGate was here\nfunction openGate() {}\n'), /no longer in/);
  assert.equal(after('async function createGate() {}\n'), '');
  assert.match(after('def scan_all():\n', 'def scan', 'scan.py'), /no longer in/);
  assert.equal(after('def scan(text):\n', 'def scan', 'scan.py'), '');
  assert.equal(after('see https://app.example.com\n', 'https://', 'list.txt'), '');
  fs.writeFileSync(path.join(root, 'src/gate.js'), 'function createGate() {}\n');
  assert.match(problemsAfter((data) => { data.problems[0].controls[0].path = 'src/Gate.js'; }), /does not exist/); // GitHub sees the difference
});

test('a status must fit what is really there', () => {
  assert.match(problemsAfter((data) => { data.problems[0].controls = []; }), /does not fit its controls/);
  assert.match(problemsAfter((data) => { data.problems[0].status = '없음'; }), /does not fit its controls/);
  assert.match(problemsAfter((data) => { data.problems[0].status = '완벽'; }), /there is no status/);
  assert.match(problemsAfter((data) => { data.problems[1].unknown_ko = ''; }), /say what is not known/);
});

test('what the law demands needs a text and a link to the law', () => {
  const law = { where_ko: '어느 법 제1조', what_ko: '지워야 한다.', url: 'https://law.example.com/1' };
  const withLaw = (values) => (data) => { data.problems[0].law = [{ ...law, ...values }]; };
  assert.equal(problemsAfter(withLaw({})), '');
  assert.match(problemsAfter(withLaw({ what_ko: '' })), /"what_ko" is empty/);
  assert.match(problemsAfter(withLaw({ url: 'law.example.com' })), /plain https/);
  const data = example();
  assert.doesNotMatch(mapOf(data), /법이 이미 요구하는 것/);
  withLaw({})(data);
  assert.match(mapOf(data), /\*\*법이 이미 요구하는 것\*\*\n\n- \[어느 법 제1조\]\(https:\/\/law\.example\.com\/1\): 지워야 한다\./);
});

test('an incident needs a source, a problem type and an honest cause', () => {
  const set = (values) => (data) => Object.assign(data.incidents[0], values);
  assert.match(problemsAfter(set({ sources: [] })), /needs a source/);
  assert.match(problemsAfter(set({ sources: [{ publisher: '신문', url: 'http://news.example.com/1', kind: 'news' }] })), /plain https/);
  assert.match(problemsAfter(set({ sources: [{ publisher: '신문', url: 'https://a.example.com/1)', kind: 'news' }] })), /plain https/);
  for (const problems of [[], 5, { P01: true }, null]) assert.match(problemsAfter(set({ problems })), /at least one problem id/);
  assert.match(problemsAfter(set({ problems: ['P77'] })), /no problem "P77"/);
  assert.match(problemsAfter(set({ problems: ['P01', 'P01'] })), /twice/);
  assert.match(problemsAfter(set({ causes: [{ cause_ko: '공격자 주장', basis: 'claimed' }] })), /add P99/);
  const wayIn = { cause_ko: '들어온 길은 공개되지 않음', basis: 'unknown' };
  const [confirmed] = example().incidents[0].causes;
  assert.match(problemsAfter(set({ causes: [confirmed, wayIn] })), /add P99/, 'one open question is enough');
  assert.equal(problemsAfter(set({ causes: [confirmed, wayIn], problems: ['P01', 'P99'] })), '');
  assert.match(problemsAfter(set({ problems: ['P01', 'P99'] })), /P99 needs a cause with the basis "unknown"/);
  assert.match(problemsAfter(set({ causes: [{ cause_ko: '주인 확인 누락', basis: 'sure' }] })), /no basis "sure"/);
  assert.match(problemsAfter(set({ occurred: '2026-04 or earlier' })), /"occurred" must be dates/);
  assert.match(problemsAfter(set({ disclosed: '2026-02-30' })), /disclosed/);
  assert.match(problemsAfter(set({ disclosed: '2027-02' })), /later than "as_of"/);
  assert.match(problemsAfter(set({ summary_ko: ' ' })), /summary_ko/);
  assert.match(problemsAfter(set({ lesson_ko: 'TODO 나중에' })), /lesson_ko/);
  assert.match(problemsAfter(set({ summary_ko: '자료는 https://leak.example/1 에 있다.' })), /belongs into "sources"/);
  assert.match(problemsAfter(set({ id: undefined })), /an id has small letters/);
  assert.match(problemsAfter(set({ occurred: '2026-06-01' })), /before it happened/);
  assert.equal(problemsAfter(set({ occurred: '2026-05-01', disclosed: '2026-05' })), '');
  const source = example().incidents[0].sources[0];
  assert.match(problemsAfter(set({ sources: [{ ...source, date: '2027-05-01' }] })), /later than "as_of"/);
  assert.match(problemsAfter(set({ sources: [{ ...source, url: `${source.url}?utm_source=mail` }] })), /plain https/);
  assert.match(problemsAfter(set({ sources: { url: source.url } })), /needs a source/);
  assert.match(problemsAfter(set({ unknown_ko: ['때'] })), /no field "unknown_ko"/);
  assert.match(problemsAfter((data) => { data.incidents.push({ ...example().incidents[0], id: 'shop-again' }); }), /"가게 주문 노출" is there twice/);
  assert.match(problemsAfter((data) => { delete data.problems[0].controls; }), /does not fit its controls/);
  assert.match(problemsAfter((data) => { data.as_of = '2027-01'; }), /must be a date/);
  assert.equal(problemsAfter((data) => { data.problems = data.problems.filter((problem) => problem.id !== 'P99'); }), 'problems: P99 (the cause is not known) must stay in the list');
  for (const key of ['title_ko', 'written_by']) assert.match(problemsAfter((data) => { delete data[key]; }), new RegExp(`the data: "${key}" is empty`));
  assert.match(problemsAfter((data) => { data.as_of = '2999-01-02'; }), /in the future/);
  assert.match(problemsAfter((data) => { data.coverage.next_ko = [{ what_ko: '목록', url: 'example.com' }]; }), /coverage\.next_ko/);
  assert.match(problemsAfter((data) => data.incidents.push(example().incidents[0])), /"shop-2026-order" is there twice/);
});

test('the documents link the incident, the problem and the code to each other', () => {
  const map = mapOf();
  assert.match(map, /\[`gate\.js`\]\(\.\.\/src\/gate\.js\) `createGate`/);
  assert.match(map, /\(korea\/2026\.md#shop-2026-order\)/);
  assert.match(map, /\| \[P01\]\(#p01\) 조회 기능 \| 1 \| 1 \| 2 \| 있음 \|/);
  assert.match(map, /\*\*관련 사고\*\*: \[한국 1건\]\(korea\/BY_PROBLEM\.md#p01\), \[해외 1건\]\(world\/BY_PROBLEM\.md#p01\), \[개인정보보호위원회 결정 2건\]/);
  assert.match(map, /Opus 5\.6도 모르는 것:\*\* 무엇으로 막을지/);
  assert.match(map, /검색어 2개/);
  const list = listOf(example());
  assert.match(list, /<a id="shop-2026-order"><\/a>/);
  assert.match(list, /\(\.\.\/KOREA_INCIDENTS_2025_2026\.md#p01\)/);
  assert.match(list, /\[당국\] 주인 확인 누락/);
  assert.match(list, /\[신문 2026-05-01\]\(https:\/\/news\.example\.com\/1\)/);
});

test('each page says what its first day means, and a ruling or a warning is published, not found out', () => {
  const data = example();
  const abroad = abroadExample();
  const pages = () => [listOf(data), new Map(world.render(abroad, data)).get('docs/world/JAPAN.md')];
  for (const page of pages()) {
    assert.match(page, /\n- \*\*일어난 때\*\*: 2026-04 \/ \*\*처음 알려짐\*\*: 2026-05-01\n/);
    assert.match(page, /"처음 알려짐"은 누리집 공지, 피해자에게 보낸 문자나 메일, 첫 기사 가운데/);
    assert.ok(!page.includes('처분 공개'));
  }
  Object.assign(data.incidents[0], { type: 'advisory', occurred: 'unknown' });
  Object.assign(abroad.incidents[0], { type: 'enforcement', occurred: 'unknown' });
  const [warning, ruling] = pages();
  assert.match(warning, /\*\*일어난 때\*\*: 확인하지 못함 \/ \*\*공개\*\*: 2026-05-01\n/);
  // Without these words a fine of today reads as if the company had kept the incident secret until today.
  assert.match(ruling, /\*\*일어난 때\*\*: 확인하지 못함 \/ \*\*처분 공개\*\*: 2026-05-01\n/);
  assert.match(ruling, /"처분 공개"는 당국의 처분이나 판결이 공개된 날입니다\. 사고는 그 전에 이미 알려졌을 수 있습니다\./);
});

test('the kind of business is known, and its table shows the most frequent problems of both lists', () => {
  assert.match(problemsAfter((data) => { data.incidents[0].sector = 'Shop'; }), /no kind of business "Shop"/);
  assert.match(problemsAfter((data) => { delete data.incidents[0].sector; }), /no kind of business/);
  const data = example();
  const abroad = abroadExample();
  for (const id of ['P02', 'P03', 'P04']) data.problems.push({ ...data.problems[0], id, name_ko: `문제 ${id}` });
  data.incidents[0].problems = ['P03', 'P04', 'P99'];
  abroad.incidents[0].problems = ['P02', 'P04'];
  const map = mapOf(data, abroad);
  assert.match(map, /\| 쇼핑몰 \| 1 \| 1 \| \[P04\]\(#p04\) 문제 P04 2건, \[P02\]\(#p02\) 문제 P02 1건, \[P03\]\(#p03\) 문제 P03 1건 \|/);
  assert.match(map, /\| 학교 \| 0 \| 0 \| {2}\|/);
  assert.match(listOf(data), /- \*\*대상\*\*: 가게\n- \*\*업종\*\*: 쇼핑몰\n/);
  assert.match(new Map(world.render(abroad, data)).get('docs/world/JAPAN.md'), /- \*\*업종\*\*: 쇼핑몰\n/);
});

test('text from the data cannot start HTML or break a table', () => {
  const data = example();
  data.incidents[0].summary_ko = '<script>alert(1)</script> | 둘~셋';
  const list = listOf(data);
  assert.ok(!list.includes('<script>'));
  assert.ok(list.includes('&lt;script>alert(1)&lt;/script> \\| 둘\\~셋'));
  data.problems[0].what_ko = '<b>1~8월</b> `a~<b>` [밖](b.md)';
  assert.ok(mapOf(data).includes('&lt;b>1\\~8월&lt;/b> `a~<b>` [밖](b.md)'));
  // One of these in a name would end the link too early, or GitHub would read it as Markdown
  data.incidents[0].name_ko = '가게 [A] _주문_ `x` *y* ~z~ | 노출\\';
  const words = '가게 \\[A\\] \\_주문\\_ \\`x\\` \\*y\\* \\~z\\~ \\| 노출\\\\';
  assert.ok(mapOf(data).includes(`- 2026-05-01 [${words}](korea/2026.md#shop-2026-order)`));
  data.incidents[0].sources[0].publisher = '신문]';
  assert.ok(listOf(data).includes('[신문\\] 2026-05-01](https://news.example.com/1)'));
});

test('a damaged data file is named, a page that nobody writes any more is found', (t) => {
  const errors = t.mock.method(console, 'error', () => {});
  t.mock.method(console, 'log', () => {});
  const place = project();
  t.after(() => fs.rmSync(place, { recursive: true, force: true }));
  const good = JSON.stringify(example());
  const after = (text) => {
    fs.writeFileSync(path.join(place, DATA), text);
    return main(['--write'], place) ? errors.mock.calls.at(-1).arguments[0] : 'fine';
  };
  assert.equal(after(good), 'fine');
  assert.equal(after(`\ufeff${good}`), 'fine');
  assert.match(after(good.replace('}', ',}')), /KOREA.*is not valid JSON/);
  assert.match(after(good.replace('"as_of":', '"as_of":"2026-01-01","as_of":')), /KOREA.*a key is there twice/);
  for (const old of ['docs/world/OLD.md', 'docs/korea/2019.md']) {
    fs.writeFileSync(path.join(place, old), '# old\n');
    assert.match(after(good), new RegExp(`${old} is not written by this tool`));
    fs.rmSync(path.join(place, old));
  }
});

test('the incidents in Korea stand on one page per year, and a page that GitHub would not show is refused', (t) => {
  const data = example();
  for (const [id, disclosed] of [['shop-2027', '2027-01-01'], ['shop-2025', '2025-12'], ['shop-2023', '2023-11-30']]) {
    data.incidents.push({ ...data.incidents[0], id, name_ko: id, occurred: 'unknown', disclosed });
  }
  const pages = new Map(renderLists(data));
  assert.deepEqual([...pages.keys()], ['docs/korea/2027.md', 'docs/korea/2026.md', 'docs/korea/2025.md', 'docs/korea/BY_PROBLEM.md']);
  assert.match(pages.get('docs/korea/2027.md'), /# 한국 사고 목록: 2027년에 알려진 1건\n[\s\S]* 다른 기간: \[2026년\]\(2026\.md\), \[2025년까지\]\(2025\.md\)\. \[문제별 목록\]/);
  assert.match(pages.get('docs/korea/2025.md'), /# 한국 사고 목록: 2025년까지 알려진 2건\n[\s\S]*id="shop-2025"[\s\S]*id="shop-2023"/);
  assert.match(mapOf(data), /\[2027년에 알려진 1건\]\(korea\/2027\.md\), \[2026년에 알려진 1건\]\(korea\/2026\.md\), \[2025년까지 알려진 2건\]\(korea\/2025\.md\), \[문제별 목록\]\(korea\/BY_PROBLEM\.md\)\n/);
  // The map names only the three newest incidents of a problem, the other page names all of them.
  const line = (disclosed, id, file) => `- ${disclosed} [${id === 'shop-2026-order' ? '가게 주문 노출' : id}](${file}#${id})\n`;
  assert.ok(mapOf(data).includes(`${line('2027-01-01', 'shop-2027', 'korea/2027.md')}${line('2026-05-01', 'shop-2026-order', 'korea/2026.md')}${line('2025-12', 'shop-2025', 'korea/2025.md')}\n`));
  assert.ok(pages.get('docs/korea/BY_PROBLEM.md').includes(`: 4건\n\n[설명과 대비책](../KOREA_INCIDENTS_2025_2026.md#p01)\n\n${line('2027-01-01', 'shop-2027', '2027.md')}`));
  assert.ok(pages.get('docs/korea/BY_PROBLEM.md').includes(line('2023-11-30', 'shop-2023', '2025.md')));

  t.mock.method(console, 'log', () => {});
  const errors = t.mock.method(console, 'error', () => {});
  data.incidents[0].summary_ko = '가'.repeat(80_000); // 3 bytes each
  const place = project(data);
  t.after(() => fs.rmSync(place, { recursive: true, force: true }));
  assert.equal(main(['--write'], place), 1);
  assert.match(errors.mock.calls[0].arguments[0], /docs\/korea\/2026\.md has 24\d{4} bytes\. .* Add its longest month to "months_with_own_page"/);
  assert.equal(errors.mock.callCount(), 1);

  // The advice fits the page: the page of a month can only be split by days, and for the other documents there is no setting.
  const advice = (months, change = () => {}) => {
    errors.mock.resetCalls();
    fs.rmSync(path.join(place, 'docs/korea'), { recursive: true }); // the pages of the run before
    data.months_with_own_page = months;
    change();
    fs.writeFileSync(path.join(place, DATA), JSON.stringify(data));
    assert.equal(main(['--write'], place), 1);
    assert.equal(errors.mock.callCount(), 1);
    return errors.mock.calls[0].arguments[0];
  };
  assert.match(advice(['2026-05']), /docs\/korea\/2026-05\.md has 24\d{4} bytes\. .* Add a day such as "2026-05-16" \(an earlier one if the month is split already\) to/);
  assert.match(advice(['2026-05-01']), /docs\/korea\/2026-05-01\.md has 24\d{4} bytes\. .* Add a later day of this month to/);
  const long = () => Object.assign(data, { incidents: [{ ...data.incidents[0], summary_ko: '주문이 보였다.' }], problems: [{ ...data.problems[0], what_ko: '가'.repeat(67_000) }, data.problems[1]] });
  assert.match(advice([], long), /docs\/KOREA_INCIDENTS_2025_2026\.md has 20\d{4} bytes\. Above about 200000 bytes .* No setting helps here/);
});

test('a month with many incidents can have a page of its own, and every link knows it', () => {
  const data = example();
  const abroad = abroadExample();
  for (const list of [data.incidents, abroad.incidents]) list.push({ ...list[0], id: `${list[0].id}-later`, name_ko: '다른 사고', disclosed: '2026-06-01' });
  data.months_with_own_page = ['2026-05'];
  abroad.pages[0].months_with_own_page = ['2026-05'];
  assert.deepEqual(findProblems(data, root), []);
  assert.deepEqual(world.findProblems(abroad, data), []);

  const korea = new Map(renderLists(data));
  assert.deepEqual([...korea.keys()], ['docs/korea/2026.md', 'docs/korea/2026-05.md', 'docs/korea/BY_PROBLEM.md']);
  assert.match(korea.get('docs/korea/2026.md'), /# 한국 사고 목록: 2026년\(5월 제외\)에 알려진 1건\n[\s\S]* 다른 기간: \[2026년 5월\]\(2026-05\.md\)\. /);
  assert.match(korea.get('docs/korea/2026-05.md'), /# 한국 사고 목록: 2026년 5월에 알려진 1건\n[\s\S]*id="shop-2026-order"/);
  assert.match(korea.get('docs/korea/BY_PROBLEM.md'), /\(2026\.md#shop-2026-order-later\)\n.*\(2026-05\.md#shop-2026-order\)/);
  assert.match(mapOf(data, abroad), /\(korea\/2026-05\.md#shop-2026-order\)/);
  assert.match(decisions.render(officialExample(), data), /\(korea\/2026-05\.md#shop-2026-order\)/);

  const pages = new Map(world.render(abroad, data));
  assert.match(pages.get('docs/world/JAPAN.md'), /# 일본\(2026년 5월 제외\): 침해사고 2025~2026\n[\s\S]*사고 1건.* 다른 기간: \[일본 2026년 5월\]\(JAPAN_2026-05\.md\)\n/);
  assert.match(pages.get('docs/world/JAPAN_2026-05.md'), /# 일본 2026년 5월: 침해사고\n[\s\S]*id="shop-2026-jp"/);
  assert.match(pages.get('docs/world/BY_PROBLEM.md'), /\(JAPAN\.md#shop-2026-jp-later\) \(일본\)\n.*\(JAPAN_2026-05\.md#shop-2026-jp\) \(일본\)/);
  assert.match(pages.get(world.DOC), /\[일본\(2026년 5월 제외\)\]\(world\/JAPAN\.md\)<br>\[일본 2026년 5월\]\(world\/JAPAN_2026-05\.md\) \| 2 \| 일본/);
  assert.match(pages.get(world.DOC), /\(world\/JAPAN_2026-05\.md#shop-2026-jp\) \(일본\)\n/);

  for (const [months, message] of [[['2026-04'], /no incident became known in "2026-04"/], [['2026-5'], /must be a month such as/], [['2026-05', '2026-05'], /is there twice/], ['2026-05', /must be a list/]]) {
    assert.match(problemsAfter((changed) => { changed.months_with_own_page = months; }), message);
    abroad.pages[0].months_with_own_page = months;
    assert.match(world.findProblems(abroad, data).join('\n'), message);
  }
});

test('a month that is too long for one page can be split at a day', () => {
  const data = example();
  const abroad = abroadExample();
  for (const list of [data.incidents, abroad.incidents]) {
    for (const disclosed of ['2026-05-15', '2026-05-16', '2026-05-31', '2026-05', '2026-06-01']) list.push({ ...list[0], id: `${list[0].id}-${disclosed}`, name_ko: `${disclosed} 사고`, disclosed });
  }
  const idsIn = (text) => [...text.matchAll(/^### <a id="[a-z-]+2026-(?:order|jp)-?([\d-]*)">/gm)].map((match) => match[1] || 'first');
  data.months_with_own_page = ['2026-05', '2026-05-16'];
  abroad.pages[0].months_with_own_page = ['2026-05', '2026-05-16'];
  assert.deepEqual(findProblems(data, root), []);
  assert.deepEqual(world.findProblems(abroad, data), []);

  const korea = new Map(renderLists(data));
  assert.deepEqual([...korea.keys()], ['docs/korea/2026.md', 'docs/korea/2026-05-16.md', 'docs/korea/2026-05.md', 'docs/korea/BY_PROBLEM.md']);
  assert.match(korea.get('docs/korea/2026-05-16.md'), /^# 한국 사고 목록: 2026년 5월 16일부터 알려진 2건$/m);
  assert.match(korea.get('docs/korea/2026-05.md'), /^# 한국 사고 목록: 2026년 5월\(5월 16일부터 제외\)에 알려진 3건$/m);
  assert.match(korea.get('docs/korea/2026.md'), /^# 한국 사고 목록: 2026년\(5월, 5월 16일부터 제외\)에 알려진 1건$/m);
  assert.deepEqual(idsIn(korea.get('docs/korea/2026-05-16.md')), ['2026-05-31', '2026-05-16']);
  assert.deepEqual(idsIn(korea.get('docs/korea/2026-05.md')).sort(), ['2026-05', '2026-05-15', 'first']);
  const pages = new Map(world.render(abroad, data));
  assert.match(pages.get('docs/world/JAPAN_2026-05-16.md'), /^# 일본 2026년 5월 16일부터: 침해사고$/m);
  assert.match(pages.get('docs/world/JAPAN_2026-05.md'), /^# 일본 2026년 5월\(5월 16일부터 제외\): 침해사고$/m);
  assert.deepEqual(idsIn(pages.get('docs/world/JAPAN_2026-05-16.md')), ['2026-05-31', '2026-05-16']);
  assert.match(pages.get('docs/world/BY_PROBLEM.md'), /\(JAPAN_2026-05-16\.md#shop-2026-jp-2026-05-31\)/);

  for (const [day, message] of [['2026-05-', /must be a month such as/], ['2026-05-32', /must be a month such as/], ['2026-05-1', /must be a month such as/], ['2026-07-01', /no incident became known in/]]) {
    assert.match(problemsAfter((changed) => { changed.months_with_own_page = [day]; }), message);
  }

  data.months_with_own_page = ['2026-05', '2026-05-15', '2026-05-31']; // split at two days
  abroad.pages[0].months_with_own_page = data.months_with_own_page;
  const split = new Map([...renderLists(data), ...world.render(abroad, data)]);
  assert.match(split.get('docs/korea/2026-05-15.md'), /^# 한국 사고 목록: 2026년 5월 15일부터\(5월 31일부터 제외\) 알려진 2건$/m);
  assert.match(split.get('docs/korea/2026-05-31.md'), /^# 한국 사고 목록: 2026년 5월 31일부터 알려진 1건$/m);
  assert.match(split.get('docs/world/JAPAN_2026-05-15.md'), /^# 일본 2026년 5월 15일부터\(5월 31일부터 제외\): 침해사고$/m);
});

test('the numbers, the titles of the pages and the links between the lists fit the incidents', () => {
  const data = example();
  const abroad = abroadExample();
  const add = (disclosed, problems) => data.incidents.push({ ...data.incidents[0], id: `shop-${disclosed}`, name_ko: disclosed, occurred: 'unknown', disclosed, problems });
  add('2027-01-01', ['P99', 'P01']);
  for (const disclosed of ['2025-06-01', '2024-07-01', '2023-06-01']) add(disclosed, ['P99']);
  data.problems.push({ ...data.problems[0], id: 'P02', name_ko: '사고가 없는 문제' });
  data.months_with_own_page = ['2026-05', '2024-07'];
  const pages = new Map(renderLists(data));
  const titleOf = (file) => pages.get(file).split('\n')[1];
  assert.equal(titleOf('docs/korea/2027.md'), '# 한국 사고 목록: 2027년에 알려진 1건');
  assert.equal(titleOf('docs/korea/2024-07.md'), '# 한국 사고 목록: 2024년 7월에 알려진 1건');
  assert.equal(titleOf('docs/korea/2025.md'), '# 한국 사고 목록: 2025년까지(2024년 7월 제외) 알려진 2건');
  data.months_with_own_page.push('2025-06'); // "2024년 7월, 6월" would read as June 2024
  assert.match(new Map(renderLists(data)).get('docs/korea/2025.md'), /2025년까지\(2024년 7월, 2025년 6월 제외\) 알려진 1건/);
  data.months_with_own_page.pop();

  const byProblem = pages.get('docs/korea/BY_PROBLEM.md');
  assert.deepEqual(byProblem.match(/^## .*$/gm), ['## <a id="p01"></a>P01 조회 기능: 2건', '## <a id="p99"></a>P99 원인 모름: 4건']);
  assert.match(byProblem, /\[해외 사고의 문제별 목록\]\(\.\.\/world\/BY_PROBLEM\.md\)/);
  const [closed, open, claimed] = ['official', 'unknown', 'claimed'].map((basis) => ({ cause_ko: '원인', basis }));
  data.incidents.slice(1, 4).forEach((incident, index) => { incident.causes = [[closed, open], [open, claimed], [claimed]][index]; });
  const map = mapOf(data, abroad);
  assert.match(map, /^P99에는 들어온 길처럼 .* 확인된 원인이 하나도 없는 사고는 한국 2건, 해외 0건입니다\.$/m);
  assert.match(map, /^\| \[P99\]\(#p99\) 원인 모름 \| 4 \| 0 \| 1 \| 모름 \|/m);
  assert.match(map, /\[한국 2건\]\(korea\/BY_PROBLEM\.md#p01\), \[해외 1건\]\(world\/BY_PROBLEM\.md#p01\)/);
  assert.match(map, /\[한국 4건\]\(korea\/BY_PROBLEM\.md#p99\), \[개인정보/); // none abroad: no link to a heading that is not there
  assert.doesNotMatch(map.split('<a id="p02">')[1].split('\n### ')[0], /관련 사고|BY_PROBLEM/);
  const abroadPages = new Map(world.render(abroad, data));
  assert.match(abroadPages.get('docs/world/BY_PROBLEM.md'), /\[한국 사고의 문제별 목록\]\(\.\.\/korea\/BY_PROBLEM\.md\)/);
  assert.match(abroadPages.get(world.DOC), /\[문제별 목록\]\(world\/BY_PROBLEM\.md\)/);
});

test('a list of months in the wrong place and a day without quotes get a clear message', () => {
  const abroad = abroadExample();
  abroad.pages[1].months_with_own_page = ['2026-05']; // the incident of this month is on the other page
  assert.match(world.findProblems(abroad, example()).join('\n'), /^us: no incident became known in "2026-05"/m);
  const inWrongPlace = { ...abroadExample(), months_with_own_page: ['2026-05'] };
  assert.match(world.findProblems(inWrongPlace, example()).join('\n'), /^world: "months_with_own_page" belongs to a region/m);
  const misspelt = abroadExample();
  misspelt.pages[0].month_with_own_page = ['2026-05'];
  assert.match(world.findProblems(misspelt, example()).join('\n'), /japan: .*month_with_own_page/);
  assert.match(problemsAfter((changed) => { changed.incidents[0].disclosed = 2026; changed.months_with_own_page = ['2026-05']; }), /^shop-2026-order: "disclosed" must be/m);
});

test('--check fails until --write has been run, and ignores Windows line ends', (t) => {
  t.mock.method(console, 'log', () => {});
  const errors = t.mock.method(console, 'error', () => {});
  const place = project();
  t.after(() => fs.rmSync(place, { recursive: true, force: true }));
  assert.equal(main([], place), 2);
  assert.equal(main(['--check'], place), 1);
  assert.match(errors.mock.calls.at(-1).arguments[0], /out of date/);
  assert.equal(main(['--write'], place), 0);
  assert.equal(main(['--check'], place), 0);
  for (const file of [MAP_DOC, 'docs/korea/2026.md', decisions.DOC, world.DOC, world.RULES_DOC, 'docs/world/JAPAN.md']) {
    const target = path.join(place, file);
    fs.writeFileSync(target, fs.readFileSync(target, 'utf8').replace(/\n/g, '\r\n'));
  }
  assert.equal(main(['--check'], place), 0);
  for (const file of [MAP_DOC, 'docs/world/JAPAN.md']) {
    fs.appendFileSync(path.join(place, file), '직접 고침\n');
    assert.equal(main(['--check'], place), 1);
    assert.equal(main(['--write'], place), 0);
  }
});

test('wrong data writes nothing', (t) => {
  t.mock.method(console, 'error', () => {});
  const data = example();
  data.incidents[0].sources = [];
  const place = project(data);
  t.after(() => fs.rmSync(place, { recursive: true, force: true }));
  assert.equal(main(['--write'], place), 1);
  assert.ok(!fs.existsSync(path.join(place, MAP_DOC)));
  const abroad = abroadExample();
  abroad.incidents[0].summary_ko = '';
  const other = project(example(), abroad);
  t.after(() => fs.rmSync(other, { recursive: true, force: true }));
  assert.equal(main(['--write'], other), 1);
  assert.ok(!fs.existsSync(path.join(other, MAP_DOC)));
  const official = officialExample();
  official.decisions[0].url = '';
  const third = project(example(), abroadExample(), official);
  t.after(() => fs.rmSync(third, { recursive: true, force: true }));
  assert.equal(main(['--write'], third), 1);
  assert.ok(!fs.existsSync(path.join(third, MAP_DOC)));
});

test('incidents that wait for somebody to write them up stand in a table of their own', () => {
  const waits = { date: '2026-12-04', name_ko: '상담 앱 | 일기 유출', cause_public: false, url: 'https://news.example.com/2' };
  const later = { date: '2026-12-31', name_ko: '가게 계정 도용', cause_public: true, url: 'https://news.example.com/3' };
  const data = example();
  const abroad = abroadExample();
  data.coverage.waiting_ko = [waits, later];
  assert.equal(findProblems(data, root).join('\n'), '');
  const map = mapOf(data, abroad);
  assert.match(map, /아직 정리하지 못한 사고 2건[\s\S]*\| 2026-12-31 \| 가게 계정 도용 \| 공개됨 \| \[news\.example\.com\]\(https:\/\/news\.example\.com\/3\) \|\n\| 2026-12-04 \| 상담 앱 \\\| 일기 유출 \| 모름 \|/);
  assert.doesNotMatch(mapOf(), /아직 정리하지 못한/, 'an empty list needs no table');
  const overseas = () => world.render(abroad, data).find(([file]) => file === world.DOC)[1];
  assert.doesNotMatch(overseas(), /아직 정리하지 못한/);
  abroad.coverage.waiting_ko = [waits];
  assert.match(overseas(), /아직 정리하지 못한 사고 1건/);

  const wrongWith = (change) => [
    problemsAfter((korea) => { korea.coverage.waiting_ko = change; }),
    abroadAfter((world_) => { world_.coverage.waiting_ko = change; }),
  ];
  const expected = [
    [undefined, /must be a list/], [[waits, waits], /is there twice/], [[{ ...waits, name_ko: '' }], /"name_ko" is empty/], [[{ ...waits, date: '2026-13' }], /bad date: 2026-13/],
    [[{ ...waits, name_ko: '[단독](주)가나상사 유출' }], /belongs into "url"/], [[{ ...waits, name_ko: '유출 https://news.example.com/2' }], /belongs into "url"/],
    [[{ ...waits, name_ko: example().incidents[0].name_ko }], /is in the list of incidents already/], [[{ ...waits, date: '2027-02-01' }], /bad date/], [[{ ...waits, url: 'http://news.example.com/2' }], /plain https/], [[{ ...waits, cause_public: 'yes' }], /true or false/], [[{ ...waits, why: 'x' }], /no field "why"/], [[null], /every entry needs "date"/], [['x', waits], /every entry needs "date"/],
  ];
  for (const [list, message] of expected) for (const answer of wrongWith(list)) assert.match(answer, message);
});

test('official decisions: every field is checked, and an incident must be in the long list', () => {
  const after = (values) => {
    const official = officialExample();
    Object.assign(official.decisions[0], values);
    return decisions.findProblems(official, example()).join('\n');
  };
  assert.equal(after({}), '');
  assert.equal(after({ org_ko: null, incident: undefined }), '');
  assert.match(after({ no: '제2026-003-004호' }), /twice/);
  assert.match(after({ no: '2026-1-2' }), /a number looks like/);
  assert.match(after({ org_ko: '' }), /"org_ko" must be a name/);
  assert.match(after({ people_ko: '' }), /"people_ko" is empty/);
  assert.match(after({ decided: '2026-06' }), /"decided" must be/);
  assert.match(after({ decided: '2027-06-01' }), /later than "as_of"/);
  assert.match(after({ what_ko: '가'.repeat(201) }), /more than 200 characters/);
  assert.match(after({ sector: 'moon' }), /no kind of business "moon"/);
  assert.match(after({ url: 'http://www.example.go.kr' }), /plain https/);
  assert.match(after({ problems: [] }), /at least one problem id/);
  assert.match(after({ problems: ['P55'] }), /no problem "P55"/);
  assert.match(after({ incident: 'gone' }), /no incident "gone"/);
  assert.match(after({ note_ko: '주의' }), /no field "note_ko"/);
  const official = officialExample();
  official.limits_ko = [''];
  official.as_of = '2999-01-02';
  assert.match(decisions.findProblems(official, example()).join('\n'), /in the future[\s\S]*an empty text/);
  const silent = officialExample();
  silent.learned_ko = [' '];
  delete silent.title_ko;
  assert.match(decisions.findProblems(silent, example()).join('\n'), /"title_ko" is empty[\s\S]*an empty text/);
});

test('official decisions: each stands once, under its first problem, and the map leads there', () => {
  const page = decisions.render(officialExample(), example());
  assert.match(page, /결정 2건을 한 줄씩 적었습니다\. 결정한 날은 2026-06-10부터 2026-07-10까지입니다\./);
  assert.match(page, /\| \[P01\]\(KOREA_INCIDENTS_2025_2026\.md#p01\) 조회 기능 \| 2 \| 있음 \|\n\| \[P99\]/);
  assert.match(page, /### <a id="p01"><\/a>P01 조회 기능: 1건\n/);
  assert.match(page, /\n\| 2026-06-10<br>\[제2026-001-002호\]\(https:\/\/www\.example\.go\.kr\/view\.do\?id=2026-0002\) \| \[가게\]\(korea\/2026\.md#shop-2026-order\)<br>\(쇼핑몰\) \| 주인을 확인하지 않았다\. \| 2026-04<br>10명 \| 과태료 300만 원 \|\n/);
  assert.match(page, /\| 개인사업자<br>\(학원\) \| 원인은 밝혀지지 않았다\.<br>함께 볼 것: \[P01\]/);
  assert.match(mapOf(), /, \[개인정보보호위원회 결정 2건\]\(KOREA_DECISIONS_2025_2026\.md#p01\)\. 최근에 한국에서 알려진 사고:\n\n- 2026-05-01/);
  const official = officialExample();
  official.decisions.shift(); // now P01 is only the second problem of a decision: no heading to jump to
  assert.match(mapOf(example(), abroadExample(), official), /\[개인정보보호위원회 결정 1건\]\(KOREA_DECISIONS_2025_2026\.md#p01\)\. 최근에/);
  const lines = decisions.render(official, example()).split('\n').filter((line) => line.includes('id="p01"'));
  assert.deepEqual(lines, ['| <a id="p01"></a>[P01](KOREA_INCIDENTS_2025_2026.md#p01) 조회 기능 | 1 | 있음 |']); // its line in the first table
  official.decisions[0].problems = ['P99'];
  assert.match(mapOf(example(), abroadExample(), official), /\[해외 1건\]\(world\/BY_PROBLEM\.md#p01\)\. 최근에/);
});

function abroadAfter(change) {
  const data = abroadExample();
  change(data);
  return world.findProblems(data, example()).join('\n');
}

test('overseas data: every text in two languages, each in the right one', () => {
  assert.equal(abroadAfter(() => {}), '');
  const set = (values) => (data) => Object.assign(data.incidents[0], values);
  assert.match(abroadAfter(set({ summary_orig: '' })), /"summary_orig" is empty/);
  assert.match(abroadAfter(set({ summary_orig: '주문이 보였다.' })), /"summary_orig" must be in the language/);
  assert.match(abroadAfter(set({ response_ko: '店舗は謝罪した。' })), /"response_ko" must be Korean/);
  assert.match(abroadAfter(set({ summary_ko: '첫 줄.\n둘째 줄.' })), /line break/);
  assert.match(abroadAfter(set({ causes: [{ cause_ko: '확인 누락.', basis: 'company' }] })), /a cause is empty/);
  assert.match(abroadAfter(set({ country: 'XX' })), /name the country "XX"/);
  assert.match(abroadAfter(set({ sector: 'software' })), /no kind of business "software"/);
  assert.match(abroadAfter(set({ lang: 'fr' })), /name the language "fr"/);
  assert.match(abroadAfter(set({ page: 'mars' })), /no page "mars"/);
  assert.match(abroadAfter(set({ problems: ['P55'] })), /no problem "P55"/);
  assert.match(abroadAfter(set({ sources: [] })), /needs a source/);
  assert.match(abroadAfter(set({ summary_orig: 'The order was visible.' })), /"summary_orig" is not written in the language "ja"/);
  assert.match(abroadAfter(set({ quote: [] })), /no field "quote"/);
  assert.match(abroadAfter((data) => {
    data.pages.push({ ...data.pages[0], key: 'europe', file: 'docs/world/EUROPE.md' });
    data.incidents.push({ ...data.incidents[0], id: 'shop-two', name_ko: '둘째 가게', page: 'europe' });
  }), /shop-two: other incidents of JP are on the page "japan"/);
  const unread = { publisher: '新聞', url: 'https://news.example.jp/1', kind: 'news' };
  assert.match(abroadAfter(set({ sources: [unread] })), /"opened"/);
  assert.match(abroadAfter(set({ sources: [{ ...unread, opened: false }] })), /somebody has read/);
  assert.match(abroadAfter(set({ id: 'shop-2026-order' })), /twice/); // the id of an incident in Korea
  assert.match(abroadAfter((data) => { delete data.written_by; }), /"written_by" is empty/);
  for (const file of ['docs/world/RULES.md', 'docs/world/BY_PROBLEM.md', 'docs/EUROPE.md']) assert.match(abroadAfter((data) => { data.pages[1].file = file; }), /us: bad file name/, file);
  assert.match(abroadAfter((data) => { data.pages[1].file = data.pages[0].file; }), /"docs\/world\/JAPAN\.md" is there twice/);
  assert.match(abroadAfter((data) => { data.pages.push('docs/world/AFRICA.md'); }), /bad file name/); // a message, not a stack trace
});

test('overseas data: a copied text says why it may be copied, and stays short', () => {
  const quote = (values) => (data) => Object.assign(data.incidents[0].quotes[0], values);
  assert.match(abroadAfter(quote({ free_text_reason: '' })), /free_text_reason/);
  assert.match(abroadAfter(quote({ source_url: 'http://example.gov' })), /plain https/);
  assert.match(abroadAfter(quote({ text_orig: 'x'.repeat(1300) })), /too long/);
  assert.match(abroadAfter(quote({ lang: 'xx' })), /name the language "xx"/);
  const rule = (values) => (data) => Object.assign(data.rules[0], values);
  assert.match(abroadAfter(rule({ verbatim: undefined })), /"verbatim"/);
  assert.match(abroadAfter(rule({ free_text_reason: 'own summary' })), /only for verbatim false/);
  assert.match(abroadAfter(rule({ verbatim: false })), /only for verbatim false/);
  assert.match(abroadAfter(rule({ note_ko: '주의' })), /no field "note_ko"/);
  assert.match(abroadAfter(rule({ deadline_ko: '' })), /deadline_ko/);
  assert.match(abroadAfter(rule({ report_url: 'example.jp' })), /plain https/);
  assert.match(abroadAfter((data) => { data.rules_overview = []; }), /no line in "rules_overview"/);
  assert.match(abroadAfter((data) => { data.rules_overview[0].rule_ids = ['gone']; }), /must name rules/);
  assert.match(abroadAfter((data) => { data.findings[0].incidents = ['gone']; }), /must name incidents/);
  assert.match(abroadAfter((data) => { data.findings[0].problems = []; }), /at least one problem id/);
});

test('no page shows a placeholder of the program', () => {
  const pages = [['map', mapOf()], ...renderLists(example()), ...world.render(abroadExample(), example()), ['decisions', decisions.render(officialExample(), example())]];
  for (const [file, text] of pages) assert.doesNotMatch(text, /\$\{|\bundefined\b|\[object /, file);
  assert.match(pages.at(-1)[1], /The numbers P01 to P01 lead to the countermeasures/); // the example has one problem with a name
});

test('the overseas pages show the original first and the translation below it', () => {
  const pages = new Map(world.render(abroadExample(), example()));
  const japan = pages.get('docs/world/JAPAN.md');
  assert.match(japan, /\*\*무슨 일이 있었나\*\*\n\n> \*\*일본어\*\*<br>注文が見えた。\n>\n> \*\*한국어\*\*<br>주문이 보였다\./);
  assert.match(japan, /- \*\*대상\*\*: 가게 \(店舗\)\n/);
  const sameName = abroadExample();
  sameName.incidents[0].org_ko = '가게(店舗)';
  assert.match(new Map(world.render(sameName, example())).get('docs/world/JAPAN.md'), /- \*\*대상\*\*: 가게\(店舗\)\n/);
  assert.match(japan, /\*\*처리와 대응\*\*\n\n> \*\*일본어\*\*<br>店舗は謝罪した。\n>\n> \*\*한국어\*\*<br>가게는 사과했다\./);
  assert.match(japan, /\*\*공식 문서의 원문\*\* \(\[CISA\]\(https:\/\/www\.example\.gov\/1\), 미국 정부 저작물\)\n\n> \*\*영어\*\*<br>Report it\./);
  assert.match(japan, /\[P01 조회 기능\]\(\.\.\/KOREA_INCIDENTS_2025_2026\.md#p01\)/);
  assert.match(japan, /\[新聞\]\(https:\/\/news\.example\.jp\/1\) 2026-05-01, 일본어 · \[店舗\]\(https:\/\/shop\.example\.jp\/1\) 직접 열지 못함\n/);
  assert.match(pages.get(world.RULES_DOC), /\| \[일본\]\(#jp\) \| 3\\~5일 \| 빨리 \| 일본 고객이 있으면\. \|/);
  assert.match(pages.get(world.RULES_DOC), /\*\*원문 그대로\*\* \(\[출처\]\(https:\/\/law\.example\.jp\/1\), 법 조문\)/);
  assert.match(pages.get(world.DOC), /\| \[P01\]\(KOREA_INCIDENTS_2025_2026\.md#p01\) 조회 기능 \| 1 \|  \| 1 \| 1 \| 있음 \|/);
  assert.match(pages.get(world.DOC), /- \*\*확인이 먼저다\.\*\* 주문이 보였다\. 막는 방법: \[P01\]\(KOREA_INCIDENTS_2025_2026\.md#p01\)<br>예: \[가게 정보 유출\]\(world\/JAPAN\.md#shop-2026-jp\) \(일본\)\n/);
  assert.match(pages.get(world.DOC), /\[일본\]\(world\/JAPAN\.md\) \| 1 \| 일본/);
  assert.equal(pages.size, 5);
  const two = abroadExample(); // several figures from one report: one heading, one link
  two.statistics.push({ ...two.statistics[0], what_orig: '二十件。', what_ko: '스무 건.' });
  const overview = new Map(world.render(two, example())).get(world.DOC);
  assert.equal(overview.split('### 건수 (일본, 2025년)').length, 2);
  assert.match(overview, /열 건\.\n\n> \*\*일본어\*\*<br>二十件。\n>\n> \*\*한국어\*\*<br>스무 건\.\n\n출처: \[警察庁\]/);
});
