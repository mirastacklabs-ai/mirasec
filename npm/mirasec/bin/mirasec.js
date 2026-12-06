#!/usr/bin/env node
'use strict';
// Launcher: resolves the prebuilt binary from the matching platform package and runs it.

const OS = { darwin: 'darwin', linux: 'linux', win32: 'windows' };
const ARCH = { x64: 'amd64', arm64: 'arm64' };

function binaryPath(platform, arch) {
  const os = OS[platform];
  const cpu = ARCH[arch];
  if (!os || !cpu) {
    throw new Error(`Unsupported platform: ${platform}/${arch}`);
  }
  const exe = os === 'windows' ? 'mirasec.exe' : 'mirasec';
  return `@mirastacklabs/mirasec-${os}-${cpu}/bin/${exe}`;
}

function main() {
  const { spawn } = require('node:child_process');
  let bin;
  try {
    bin = require.resolve(binaryPath(process.platform, process.arch));
  } catch (err) {
    console.error(`mirasec: ${err.code === 'MODULE_NOT_FOUND'
      ? `platform package for ${process.platform}/${process.arch} is not installed (reinstall without --omit=optional)`
      : err.message}`);
    process.exit(1);
  }
  const child = spawn(bin, process.argv.slice(2), { stdio: 'inherit' });
  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.on(sig, () => child.kill(sig));
  }
  child.on('error', (err) => {
    console.error(`mirasec: ${err.message}`);
    process.exit(1);
  });
  child.on('exit', (code, signal) => {
    if (signal) {
      process.kill(process.pid, signal);
    } else {
      process.exit(code ?? 1);
    }
  });
}

module.exports = { binaryPath };

if (require.main === module) {
  main();
}
