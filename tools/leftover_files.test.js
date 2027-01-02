'use strict';

// The web server examples refuse database copies and old settings that somebody left in the web folder.
// nginx and Apache use one rule. IIS knows no patterns, so its lists must refuse nearly the same addresses. Unusual names
// (my.cnf_old, shop.cfg_20260101.zip) are refused by the rule only.
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');

const read = (name) => readFileSync(path.join(__dirname, '..', 'templates', name), 'utf8').replaceAll('\r\n', '\n'); // Git for Windows
const only = (text, pattern) => {
  const found = [...text.matchAll(pattern)];
  assert.equal(found.length, 1, String(pattern));
  return found[0][1];
};
const nginx = read('nginx/reverse-proxy-hardened.conf');
const apache = read('apache/leftover-files.htaccess');
const leftover = only(nginx, /^ {4}location ~\* "(.*)" \{$/gm);
const hidden = only(nginx, /^ {4}location ~ (\/\\\..*) \{$/gm);
const files = only(apache, /^<FilesMatch "\(\?i\)(.*)">\n {4}Require all denied\n<\/FilesMatch>$/gm);
const folders = only(apache, /^RedirectMatch 404 "(.*)"$/gm);

const iis = read('iis/leftover-files.web.config');
const listed = (name) => {
  const [removed, added] = ['remove', 'add'].map((tag) => [...iis.matchAll(new RegExp(`<${tag} ${name}="([^"]+)"`, 'g'))].map((m) => m[1].toLowerCase()));
  assert.deepEqual(removed, added); // IIS answers nothing but errors (500.19) when a line is already in the settings of the server
  assert.equal(new Set(added).size, added.length);
  return added;
};
const extensions = listed('fileExtension');
const sequences = listed('sequence');

const servers = {
  nginx: (url) => new RegExp(leftover, 'i').test(url) || new RegExp(hidden).test(url),
  apache: (url) => new RegExp(files, 'i').test(path.posix.basename(url)) || new RegExp(folders).test(url),
  iis: (url) => extensions.includes(path.posix.extname(url).toLowerCase()) || sequences.some((part) => url.toLowerCase().includes(part)),
};

test('nginx and Apache use the same rule for leftover files', () => {
  assert.equal(files, `^\\.(?!well-known$)|${leftover}`); // without a folder of that name, a program answers below it
});

test('the line for an app on Windows refuses other spellings of a file', () => {
  const rule = only(nginx, /^ {4}# location ~ "(.*)" \{ return 403; \}$/gm);
  const refused = (url) => new RegExp(rule).test(Buffer.from(url).toString('latin1')); // nginx compares bytes
  for (const url of ['/shop.sql.', '/shop.sql ', '/shop.sql./', '/shop.sql::$DATA', '/js\\..\\.env', '/js\\..\\.git\\config', '/shop.sql\\/', '/ENV~1', '/GIT~1/config', '/GIT~1:$I30:$INDEX_ALLOCATION/config', '/SHOPSQ~1.GZ', '/회원명~1.GZ']) {
    assert.equal(refused(url), true, url);
  }
  for (const url of ['/', '/index.html', '/~kim/', '/~1234/x.jpg', '/kids/age/3~5/', '/goods/list/price/10000~50000', '/brand/A.P.C./list', '/js/app.config.js', '/.well-known/security.txt']) {
    assert.equal(refused(url), false, url);
  }
});

test('pages that end like such a file can be let through as the comment says', () => {
  const [, before, after] = nginx.match(/put (\S+) in front of the rule and (\S+) behind it\./);
  const rule = new RegExp(before + leftover + after, 'i');
  for (const url of ['/member/minsu.bak', '/brand/ABC.Inc/']) {
    assert.equal(servers.nginx(url), true, url);
    assert.equal(rule.test(url), false, url);
  }
  for (const url of ['/shop.sql', '/config.php.bak', '/old/member/a.sql', '/member/login.php.bak', '/member/dbconn.inc', '/member/a.sql', '/brand/brand.mdb', '/brand/old/dbconn.inc']) assert.equal(rule.test(url), true, url);
});

for (const [name, refuses] of Object.entries(servers)) {
  test(`${name} refuses what somebody left behind and serves the rest`, () => {
    for (const url of ['/shop.sql', '/backup/SHOP_2019.SQL', '/db.sql.gz', '/shop.sql.20260101', '/shop.sql2', '/data.sqlite3', '/member.mdb', '/a.bak',
      '/config.php.bak', '/config.php_20260101', '/config.php.old', '/web.config.bak', '/index.jsp-copy', '/index.php~', '/lib/dbconn.inc', '/config.ini', '/db.conf', '/my.cnf', '/app.cfg', '/old/site.backup',
      '/.env', '/.env.local', '/.git/config', '/shop/.git/HEAD', '/.htpasswd', '/shop.sql/', '/config.php.bak/', '/config.php_backup', '/config.php_orig', '/config.php_org', '/config.php.txt', '/shop.sql_old', '/shop.sql.tar.gz', '/shop.dmp.zip', '/shop.mdf.zip', '/shop.dump.gz', '/shop.accdb.zip', '/web.config.txt', '/web.config_old', '/shop.sql2.gz/', '/a.bak//',
      '/shop.sql-20260101.gz', '/shop.sql.1.gz', '/shop.sql_old.zip', '/app.config_old', '/connectionStrings.config.20260101', '/connectionStrings.config.copy', '/connectionStrings.config.old.txt', '/appSettings.config.zip',
      '/shop.sql-20260101.tar.gz', '/shop.sql_20260101.tgz', '/shop.sql.1.tar.gz', '/shop.dump.tar.gz', '/shop.bak_20260101.zip', '/my.cnf.gz', '/lib/dbconn.inc.zip', '/shop.sql.alz', '/member.mdb.egg', '/shop.sql.txt', '/dbconn.inc.txt', '/app.config.zip', '/shop.dump.rar',
      '/shop.sql.copy.rar', '/shop.sql.tar', '/shop.sql.tar.bz2', '/shop.sql_bk', '/shop.sql - 복사본.gz', '/shop.sql (1).zip', '/config.php.bk', '/config.php_new', '/config.php.tmp', '/shop.ldf', '/site.wpress', '/prod.env', '/ - 복사본.env',
      '/dbconn.inc_old', '/dbconn.inc.20190311', '/config.ini-20260101', '/shop.db_20260101.zip', '/site.backup_20260101.zip',
      '/.docker/config.json', '/.ssh/id_rsa.txt', ...(name === 'iis' ? [] : ['/web.config', '/config.ini_save', '/my.cnf_old', '/shop.cfg_20260101.zip'])]) {
      assert.equal(refuses(url), true, url);
    }
    for (const url of ['/', '/index.php', '/index.html', '/config.php', '/css/site.css', '/img/photo.old-town.jpg', '/files/price-list.zip', '/board/view.php',
      '/sqlite-guide.html', '/backup-service.html', '/js/app.2026.js', '/js/app.config.js', '/js/env.config.json', '/js/appSettings.config.js', '/app/1_0_0_1/connectionStrings.config.deploy', '/assets/app.config-8f3a21.js', '/goods/inc/list.html', '/conf/guide.html', '/locale/ko/viewer.properties', '/.well-known/security.txt', '/.well-known/acme-challenge/token', '/a.b/c.png',
      '/font.backup.woff', '/css/style.backup.css', '/img/shelf.mdf.jpg', '/js/var.dump.js', '/app-1.2.3.tar.gz', '/files/price.2026-01.zip', '/files/backup-20260101.zip',
      '/robots.txt', '/files/manual.txt', '/goods/list/price/10000~50000', '/~kim/', '/learn/app-settings.html']) {
      assert.equal(refuses(url), false, url);
    }
  });
}
