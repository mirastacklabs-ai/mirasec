import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { binaryPath } = require('../mirasec/bin/mirasec.js');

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
