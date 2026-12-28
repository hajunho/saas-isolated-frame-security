'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { lookup } = require('node:dns/promises');

function freePort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
}

/** Send one request with the target exactly as written (fetch() would normalise it) and return the status line. */
async function rawStatus(host, port, target) {
  // The address listen(port, 'localhost') binds. connect(port, 'localhost') skips ::1 on a Linux
  // machine whose only IPv6 address is the loopback, and would miss the server.
  const { address } = await lookup(host);
  return new Promise((resolve, reject) => {
    let reply = '';
    const socket = net.connect(port, address, () => {
      socket.write(`GET ${target} HTTP/1.1\r\nHost: ${host}:${port}\r\nConnection: close\r\n\r\n`);
    });
    socket.setEncoding('latin1');
    socket.on('data', (chunk) => { reply += chunk; });
    socket.on('end', () => resolve(reply.split('\r\n', 1)[0]));
    socket.on('error', reject);
  });
}

test('demo server answers unusual request targets instead of crashing', async (t) => {
  const [parentPort, sandboxPort] = [await freePort(), await freePort()];
  const server = spawn(process.execPath, [path.join(__dirname, 'server.js')], {
    env: { ...process.env, PARENT_PORT: String(parentPort), SANDBOX_PORT: String(sandboxPort) },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  t.after(() => server.kill());
  await new Promise((resolve, reject) => {
    let log = '';
    server.stdout.on('data', (chunk) => {
      log += chunk;
      if (log.split('listening on').length === 3) resolve();
    });
    server.once('exit', (code) => reject(new Error(`server.js exited early with code ${code}`)));
  });

  for (const [host, port, page] of [['localhost', parentPort, '/'], ['127.0.0.1', sandboxPort, '/form']]) {
    // Regression: `new URL('//', base)` throws, and that ended the process for every visitor.
    assert.equal(await rawStatus(host, port, '//'), 'HTTP/1.1 404 Not Found');
    assert.equal(await rawStatus(host, port, '//['), 'HTTP/1.1 404 Not Found');
    assert.equal(await rawStatus(host, port, 'http://evil.example/'), 'HTTP/1.1 400 Bad Request');
    assert.equal(await rawStatus(host, port, page), 'HTTP/1.1 200 OK');
  }
});
