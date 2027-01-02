'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { anchorsOf, brokenLinks, plainStars, shownStars, slugOf } = require('./check_links');

test('headings get the same names as on GitHub', () => {
  assert.equal(slugOf('4. 15-Minute Incident Response (IR) & 72-Hour PIPC/KISA Checklist'), '4-15-minute-incident-response-ir--72-hour-pipckisa-checklist');
  assert.equal(slugOf('<a id="p01"></a>P01 · `x_y` [링크](a.md)?'), 'p01--x_y-링크');
  assert.deepEqual([...anchorsOf('# 하나\n## 하나\n```\n# 예시\n```\n### <a id="b-1"></a>둘')], ['하나', '하나-1', 'b-1', '둘']);
});

test('a missing file and a renamed heading are found, examples in code are not links', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'links-'));
  try {
    fs.mkdirSync(path.join(root, 'sub'));
    fs.writeFileSync(path.join(root, 'sub', 'b.md'), '## 새 이름\n[위로](../a.md#처음) [없는 제목](../a.md#끝)\n');
    fs.writeFileSync(path.join(root, 'a.md'), [
      '# 처음', '[같은 문서](#처음) [아래](sub/b.md#%EC%83%88-%EC%9D%B4%EB%A6%84) [폴더](sub/) [밖](https://example.com/none)',
      '[옛 이름](sub/b.md#옛-이름)', '[없는 파일](c.md "제목")', '`[예시](d.md)`', '```', '[예시](e.md)', '```'].join('\n'));
    assert.deepEqual(brokenLinks(root).sort(), ['a.md: c.md', 'a.md: sub/b.md#옛-이름', 'sub/b.md: ../a.md#끝']);
  } finally {
    fs.rmSync(root, { recursive: true });
  }
});

test('links in other spellings are looked at, too', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'links-'));
  try {
    fs.writeFileSync(path.join(root, 'Real (1).md'), '# 하나\n');
    fs.writeFileSync(path.join(root, 'a.md'), [
      '[있음](<Real (1).md#하나>) [있음](Real%20(1).md "제목") [^1]: 각주', '[큰 글자](<real (1).md>)', "[제목](b.md 'x')", '<a href="c.html">밖</a> <img alt="" src="d.png">',
      '[이름]: e.md', '[기호](%ZZ.md)', '[저장소 밖](../)', '[밖](https://example.com/a(1))'].join('\n'));
    assert.deepEqual(brokenLinks(root), ['real (1).md', 'b.md', 'c.html', 'd.png', 'e.md', '%ZZ.md', '../'].map((target) => `a.md: ${target}`));
  } finally {
    fs.rmSync(root, { recursive: true });
  }
});

test('bold text that GitHub would show with its stars is found', () => {
  for (const line of ['**도구(스킬)**은 쓴다', '**"말"**이라', '값**(예)** 하나', '**`코드`**를', '** 빈칸**', '**빈칸 **', '**끝이 없다', '**1+**는']) {
    assert.ok(plainStars(line), line);
  }
  for (const line of ['**도구(스킬)은** 쓴다', '"**말**"이라', '**말**이다', '(**예**)는', '**예(1)**, **둘**: 셋', '**[링크](a.md)**.', '`**(예)**는`', '\\*\\*(예)\\*\\*는', '***둘 다***', '별 * 하나', '**30℃**에서', '**Windows®**는', '<b>말</b> 하나']) {
    assert.ok(!plainStars(line), line);
  }
});

test('visible stars are found in every document, but not in examples in code', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'stars-'));
  try {
    fs.mkdirSync(path.join(root, 'sub'));
    fs.writeFileSync(path.join(root, 'sub', 'a.md'), '처음\n**말(예)**는\n```\n**말(예)**는\n```\n');
    assert.deepEqual(shownStars(root), ['sub/a.md: **말(예)**는']);
    // Behind such a tag nothing becomes bold before the next empty line
    fs.writeFileSync(path.join(root, 'sub', 'a.md'), '<details>\n<summary>제목</summary>\n**하나**\n\n**둘**\n</details>\n\n<h1 align="center">**셋**</h1>\n\n<b>넷</b> **다섯**\n');
    assert.deepEqual(shownStars(root), ['sub/a.md: **하나**', 'sub/a.md: <h1 align="center">**셋**</h1>']);
  } finally {
    fs.rmSync(root, { recursive: true });
  }
});

test('the README leads to every page with incidents in Korea', () => {
  const root = path.resolve(__dirname, '..');
  const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
  for (const name of fs.readdirSync(path.join(root, 'docs', 'korea'))) assert.ok(readme.includes(`](docs/korea/${name})`), `README.md needs a link to docs/korea/${name}`);
});

test('the documents of this repository have no broken links and no visible stars', () => {
  const root = path.resolve(__dirname, '..');
  assert.deepEqual(brokenLinks(root), []);
  assert.deepEqual(shownStars(root), []);
});
