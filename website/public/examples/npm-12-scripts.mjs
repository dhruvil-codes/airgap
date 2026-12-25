// Which scripts run on npm 11 and npm 12? Serves one harmless package from a local registry
// and records every script that runs. Usage: node npm-12-scripts.mjs > npm-12-scripts.json
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const VERSIONS = ['11.19.1', '12.2.3'];
const root = mkdtempSync(join(tmpdir(), 'npm-12-scripts-'));
const eventsFile = join(root, 'events');
const record = (event) => `require('node:fs').appendFileSync(process.env.EVENTS, ${JSON.stringify(event + '\n')});\n`;

function run(command, args, cwd, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { PATH: process.env.PATH, HOME: root, EVENTS: eventsFile, npm_config_audit: 'false', npm_config_fund: 'false', npm_config_update_notifier: 'false', ...env },
    });
    let output = '';
    child.stdout.on('data', (data) => (output += data));
    child.stderr.on('data', (data) => (output += data));
    child.on('error', reject);
    child.on('close', (exit) => resolve({ exit, output }));
  });
}

async function must(...args) {
  const result = await run(...args);
  if (result.exit !== 0) throw new Error(result.output);
  return result;
}

const dep = join(root, 'dep');
mkdirSync(dep);
writeFileSync(join(dep, 'package.json'), JSON.stringify({ name: 'marker-dep', version: '1.0.0', main: 'index.js', scripts: { postinstall: 'node postinstall.js' } }));
writeFileSync(join(dep, 'postinstall.js'), record('dependency postinstall'));
writeFileSync(join(dep, 'index.js'), record('dependency code, loaded by the test'));
await must('npm', ['pack'], dep);
const tarball = readFileSync(join(dep, 'marker-dep-1.0.0.tgz'));

const server = createServer((req, res) => {
  if (req.url.endsWith('.tgz')) return res.end(tarball);
  if (!req.url.startsWith('/marker-dep')) return res.writeHead(404).end('{}');
  const version = {
    name: 'marker-dep', version: '1.0.0', main: 'index.js', hasInstallScript: true, scripts: { postinstall: 'node postinstall.js' },
    dist: { tarball: `${registry}/marker-dep-1.0.0.tgz`, integrity: `sha512-${createHash('sha512').update(tarball).digest('base64')}` },
  };
  res.setHeader('content-type', 'application/json');
  res.end(JSON.stringify({ name: 'marker-dep', 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': version } }));
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const registry = `http://127.0.0.1:${server.address().port}`;

const trials = [];
try {
  for (const version of VERSIONS) {
    const tool = join(root, `npm-${version}`);
    mkdirSync(tool);
    await must('npm', ['install', '--prefix', tool, '--ignore-scripts', `npm@${version}`], tool);
    const cli = join(tool, 'node_modules/npm/bin/npm-cli.js');

    for (const [id, steps] of [
      ['install', [['install', 'marker-dep']]],
      ['clone a repo, then plain install', [['install']]],
      ['install --ignore-scripts', [['install', 'marker-dep', '--ignore-scripts']]],
      ['install, then npm test', [['install', 'marker-dep'], ['test']]],
      ['install, approve-scripts, then rebuild', [['install', 'marker-dep'], ['approve-scripts', 'marker-dep'], ['rebuild']]],
    ]) {
      const project = mkdtempSync(join(root, 'project-'));
      writeFileSync(join(project, 'package.json'), JSON.stringify({
        name: 'sample', version: '1.0.0',
        ...(id.startsWith('clone') ? { dependencies: { 'marker-dep': '1.0.0' } } : {}),
        scripts: { postinstall: 'node mark.cjs', pretest: 'node mark.cjs', test: 'node test.cjs' },
      }));
      writeFileSync(join(project, 'mark.cjs'), "require('node:fs').appendFileSync(process.env.EVENTS, `project ${process.env.npm_lifecycle_event}\\n`);\n");
      writeFileSync(join(project, 'test.cjs'), record('project test') + "require('marker-dep');\n");
      writeFileSync(eventsFile, '');
      const exits = [];
      let output = '';
      for (const args of steps) {
        const result = await run(process.execPath, [cli, ...args], project, { npm_config_registry: registry });
        exits.push(result.exit);
        output += result.output;
      }
      const ran = readFileSync(eventsFile, 'utf8').trim().split('\n').filter(Boolean);
      const { allowScripts } = JSON.parse(readFileSync(join(project, 'package.json'), 'utf8'));
      trials.push({
        npm: version, commands: id, exits, ran, ...(allowScripts ? { allowScripts } : {}),
        warnings: output.split('\n').filter((line) => /script/i.test(line) && /warn|error/i.test(line)).slice(0, 6),
      });
    }
  }
  console.log(JSON.stringify({ measured: new Date().toISOString().slice(0, 10), os: process.platform, node: process.version, trials }, null, 2));
} finally {
  server.close();
  rmSync(root, { recursive: true, force: true });
}
