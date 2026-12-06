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

// Exit status for a finished child: its own code, or 128+signal number when a signal killed it.
function exitCodeFor(code, signal) {
  if (signal) {
    const n = require('node:os').constants.signals[signal];
    return 128 + (n || 0);
  }
  return code ?? 1;
}

function run(bin, args) {
  const { spawn } = require('node:child_process');
  const child = spawn(bin, args, { stdio: 'inherit' });
  const forwarders = {};
  for (const sig of ['SIGINT', 'SIGTERM']) {
    forwarders[sig] = () => child.kill(sig);
    process.on(sig, forwarders[sig]);
  }
  child.on('error', (err) => {
    console.error(`mirasec: ${err.message}`);
    process.exit(1);
  });
  child.on('exit', (code, signal) => {
    // Drop the forwarders so a late signal is not sent to a dead child, then mirror the exit
    // status (never 0 after a signal kill).
    for (const sig of Object.keys(forwarders)) process.removeListener(sig, forwarders[sig]);
    process.exit(exitCodeFor(code, signal));
  });
  return child;
}

function main() {
  let bin;
  try {
    bin = require.resolve(binaryPath(process.platform, process.arch));
  } catch (err) {
    console.error(`mirasec: ${err.code === 'MODULE_NOT_FOUND'
      ? `platform package for ${process.platform}/${process.arch} is not installed (reinstall without --omit=optional)`
      : err.message}`);
    process.exit(1);
  }
  run(bin, process.argv.slice(2));
}

module.exports = { binaryPath, exitCodeFor, run };

if (require.main === module) {
  main();
}
