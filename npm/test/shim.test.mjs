import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { binaryPath, exitCodeFor } = require('../mirasec/bin/mirasec.js');

test('maps supported platforms to package binaries', () => {
  assert.equal(binaryPath('win32', 'x64'), '@mirastacklabs/mirasec-windows-amd64/bin/mirasec.exe');
  assert.equal(binaryPath('darwin', 'arm64'), '@mirastacklabs/mirasec-darwin-arm64/bin/mirasec');
  assert.equal(binaryPath('linux', 'x64'), '@mirastacklabs/mirasec-linux-amd64/bin/mirasec');
  assert.equal(binaryPath('linux', 'arm64'), '@mirastacklabs/mirasec-linux-arm64/bin/mirasec');
});

test('throws on unsupported platform', () => {
  assert.throws(() => binaryPath('freebsd', 'x64'), /Unsupported platform/);
  assert.throws(() => binaryPath('linux', 'ia32'), /Unsupported platform/);
});

test('exitCodeFor mirrors exit codes and maps signals to 128+n', () => {
  assert.equal(exitCodeFor(0, null), 0);
  assert.equal(exitCodeFor(3, null), 3);
  assert.equal(exitCodeFor(null, null), 1);
  assert.equal(exitCodeFor(null, 'SIGTERM'), 143);
  assert.equal(exitCodeFor(null, 'SIGINT'), 130);
});

test('launcher exits 143 (not 0) when the child dies from SIGTERM', { skip: process.platform === 'win32' }, () => {
  const shim = join(dirname(fileURLToPath(import.meta.url)), '..', 'mirasec', 'bin', 'mirasec.js');
  const code = `require(${JSON.stringify(shim)}).run('/bin/sh', ['-c', 'kill -TERM $$'])`;
  const r = spawnSync(process.execPath, ['-e', code], { encoding: 'utf8' });
  assert.equal(r.status, 143, r.stderr);
});
