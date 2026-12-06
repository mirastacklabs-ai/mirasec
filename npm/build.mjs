#!/usr/bin/env node
// Builds the npm packages from GoReleaser output.
//   node npm/build.mjs --dist dist --version 0.1.0 --out npm-dist
// Writes npm-dist/mirasec (launcher) and npm-dist/mirasec-<os>-<arch> (six platform packages),
// then runs `npm pack` on each so npm-dist/*.tgz holds 7 tarballs.
import { readFileSync, writeFileSync, mkdirSync, copyFileSync, chmodSync, readdirSync, rmSync, existsSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { parseArgs } from 'node:util';

const here = dirname(fileURLToPath(import.meta.url));
const TARGETS = [
  { os: 'darwin', arch: 'amd64', nodeOs: 'darwin', nodeCpu: 'x64' },
  { os: 'darwin', arch: 'arm64', nodeOs: 'darwin', nodeCpu: 'arm64' },
  { os: 'linux', arch: 'amd64', nodeOs: 'linux', nodeCpu: 'x64' },
  { os: 'linux', arch: 'arm64', nodeOs: 'linux', nodeCpu: 'arm64' },
  { os: 'windows', arch: 'amd64', nodeOs: 'win32', nodeCpu: 'x64' },
  { os: 'windows', arch: 'arm64', nodeOs: 'win32', nodeCpu: 'arm64' },
];

const { values } = parseArgs({
  options: {
    dist: { type: 'string', default: 'dist' },
    version: { type: 'string' },
    out: { type: 'string', default: 'npm-dist' },
  },
});
if (!values.version) {
  console.error('usage: build.mjs --dist <dir> --version <semver> --out <dir>');
  process.exit(2);
}
const version = values.version.replace(/^v/, '');
const { dist, out } = values;

function findBinary(os, arch) {
  const exe = os === 'windows' ? 'mirasec.exe' : 'mirasec';
  if (!existsSync(dist)) throw new Error(`dist directory not found: ${dist}`);
  const dir = readdirSync(dist, { withFileTypes: true })
    .filter((e) => e.isDirectory() && e.name.startsWith(`mirasec_${os}_${arch}`))
    .map((e) => e.name)[0];
  const p = dir && join(dist, dir, exe);
  if (!p || !existsSync(p)) throw new Error(`binary not found for ${os}/${arch} in ${dist}`);
  return p;
}

function pack(dir) {
  const r = spawnSync('npm', ['pack', '--pack-destination', resolve(out)], { cwd: dir, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`npm pack failed in ${dir}: ${r.stderr}`);
}

try {
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });

  for (const t of TARGETS) {
    const exe = t.os === 'windows' ? 'mirasec.exe' : 'mirasec';
    const dir = join(out, `mirasec-${t.os}-${t.arch}`);
    mkdirSync(join(dir, 'bin'), { recursive: true });
    const dest = join(dir, 'bin', exe);
    copyFileSync(findBinary(t.os, t.arch), dest);
    chmodSync(dest, 0o755);
    writeFileSync(join(dir, 'package.json'), JSON.stringify({
      name: `@mirastacklabs/mirasec-${t.os}-${t.arch}`,
      version,
      description: `mirasec binary for ${t.os}/${t.arch}`,
      license: 'Apache-2.0',
      repository: { type: 'git', url: 'git+https://github.com/mirastacklabs-ai/mirasec.git' },
      os: [t.nodeOs],
      cpu: [t.nodeCpu],
      files: ['bin'],
    }, null, 2) + '\n');
  }

  const launcher = join(out, 'mirasec');
  mkdirSync(join(launcher, 'bin'), { recursive: true });
  const tmpl = JSON.parse(readFileSync(join(here, 'mirasec', 'package.json.tmpl'), 'utf8'));
  tmpl.version = version;
  for (const k of Object.keys(tmpl.optionalDependencies)) tmpl.optionalDependencies[k] = version;
  writeFileSync(join(launcher, 'package.json'), JSON.stringify(tmpl, null, 2) + '\n');
  copyFileSync(join(here, 'mirasec', 'bin', 'mirasec.js'), join(launcher, 'bin', 'mirasec.js'));
  chmodSync(join(launcher, 'bin', 'mirasec.js'), 0o755);

  for (const t of TARGETS) pack(join(out, `mirasec-${t.os}-${t.arch}`));
  pack(launcher);
} catch (err) {
  console.error(`build.mjs: ${err.message}`);
  process.exit(1);
}
