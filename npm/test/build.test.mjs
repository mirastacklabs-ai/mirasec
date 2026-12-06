import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const here = dirname(fileURLToPath(import.meta.url));
const buildScript = join(here, '..', 'build.mjs');
const targets = [
  ['darwin', 'amd64', 'darwin', 'x64'],
  ['darwin', 'arm64', 'darwin', 'arm64'],
  ['linux', 'amd64', 'linux', 'x64'],
  ['linux', 'arm64', 'linux', 'arm64'],
  ['windows', 'amd64', 'win32', 'x64'],
  ['windows', 'arm64', 'win32', 'arm64'],
];

function fakeDist() {
  const root = mkdtempSync(join(tmpdir(), 'mirasec-npm-'));
  const dist = join(root, 'dist');
  for (const [os, arch] of targets) {
    const suffix = arch === 'amd64' ? '_v1' : os === 'windows' || os === 'linux' || os === 'darwin' ? '_v8.0' : '';
    const d = join(dist, `mirasec_${os}_${arch}${suffix}`);
    mkdirSync(d, { recursive: true });
    writeFileSync(join(d, os === 'windows' ? 'mirasec.exe' : 'mirasec'), 'fake-binary');
  }
  writeFileSync(join(root, 'LICENSE'), 'license text');
  writeFileSync(join(root, 'README.md'), '# readme');
  return { root, dist, out: join(root, 'npm-dist') };
}

test('build produces the launcher and six platform packages', () => {
  const { root, dist, out } = fakeDist();
  const r = spawnSync('node', [buildScript, '--dist', dist, '--version', '1.2.3', '--out', out, '--root', root], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);

  const dirs = readdirSync(out, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name).sort();
  assert.deepEqual(dirs, ['mirasec', ...targets.map(([o, a]) => `mirasec-${o}-${a}`)].sort());
  assert.equal(readdirSync(out).filter((f) => f.endsWith('.tgz')).length, 7);

  for (const [os, arch, nodeOs, nodeCpu] of targets) {
    const p = JSON.parse(readFileSync(join(out, `mirasec-${os}-${arch}`, 'package.json'), 'utf8'));
    assert.equal(p.name, `@mirastacklabs/mirasec-${os}-${arch}`);
    assert.deepEqual(p.os, [nodeOs]);
    assert.deepEqual(p.cpu, [nodeCpu]);
    assert.equal(p.version, '1.2.3');
    assert.equal(p.scripts, undefined);
    assert.ok(p.files.includes('LICENSE') && p.files.includes('README.md'));
    assert.equal(readFileSync(join(out, `mirasec-${os}-${arch}`, 'LICENSE'), 'utf8'), 'license text');
    assert.ok(existsSync(join(out, `mirasec-${os}-${arch}`, 'README.md')));
    assert.ok(existsSync(join(out, `mirasec-${os}-${arch}`, 'bin', os === 'windows' ? 'mirasec.exe' : 'mirasec')));
  }

  const l = JSON.parse(readFileSync(join(out, 'mirasec', 'package.json'), 'utf8'));
  assert.equal(l.name, 'mirasec');
  assert.equal(l.version, '1.2.3');
  assert.equal(l.mcpName, 'io.github.mirastacklabs-ai/mirasec');
  assert.equal(l.license, 'Apache-2.0');
  assert.equal(l.bin.mirasec, 'bin/mirasec.js');
  const deps = Object.entries(l.optionalDependencies);
  assert.equal(deps.length, 6);
  for (const [name, v] of deps) {
    assert.match(name, /^@mirastacklabs\/mirasec-(darwin|linux|windows)-(amd64|arm64)$/);
    assert.equal(v, '1.2.3');
  }
  assert.ok(existsSync(join(out, 'mirasec', 'bin', 'mirasec.js')));
  assert.deepEqual(l.files, ['bin/mirasec.js', 'LICENSE', 'README.md']);
  assert.ok(existsSync(join(out, 'mirasec', 'LICENSE')) && existsSync(join(out, 'mirasec', 'README.md')));
});

test('build fails when a binary is missing', () => {
  const { root, dist, out } = fakeDist();
  const r = spawnSync('node', [buildScript, '--dist', join(dist, 'nope'), '--version', '1.2.3', '--out', out, '--root', root], { encoding: 'utf8' });
  assert.notEqual(r.status, 0);
});

test('build refuses an --out that would delete the working tree', () => {
  const { root, dist } = fakeDist();
  for (const bad of ['.', '/', root, dist, dirname(root)]) {
    const r = spawnSync('node', [buildScript, '--dist', dist, '--version', '1.2.3', '--out', bad, '--root', root], { cwd: root, encoding: 'utf8' });
    assert.equal(r.status, 2, `--out ${bad}: ${r.stderr}`);
    assert.ok(existsSync(join(dist, 'mirasec_linux_amd64_v1', 'mirasec')), `dist survived --out ${bad}`);
  }
});

test('build fails when LICENSE is missing', () => {
  const { root, dist, out } = fakeDist();
  rmSync(join(root, 'LICENSE'));
  const r = spawnSync('node', [buildScript, '--dist', dist, '--version', '1.2.3', '--out', out, '--root', root], { encoding: 'utf8' });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /LICENSE/);
});
