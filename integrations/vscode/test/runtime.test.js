'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { setTimeout: delay } = require('node:timers/promises');
const { binary, currentFile, parse, environment, Queue, report, draft, relevant } = require('../runtime');

const root = path.resolve('synthetic project');
const first = { id: 'a', path: 'src/main.ts', line: 1, title: 'A', severity: 'high', rule: 'SD.A' };
const scan = { version: 1, root, id: 'snapshot', findings: [first] };

test('only accepts versioned output for its own root and workspace paths', () => {
  assert.deepEqual(parse(JSON.stringify(scan), root), scan);
  for (const invalid of ['../x', '/tmp/a', 'a/../../b', 'a\\b', 'a\n.js']) {
    assert.throws(() => parse(JSON.stringify({ ...scan, findings: [{ ...first, path: invalid }] }), root));
  }
  for (const invalid of [{ version: 2 }, { root: root + 's' }, { findings: null }]) {
    assert.throws(() => parse(JSON.stringify({ ...scan, ...invalid }), root));
  }
  assert.throws(() => parse('{"id":"never complete"', root));
});

test('only passes allowlisted environment and ignores tools supplied from workspace PATH', () => {
  const clean = path.resolve('tools');
  const env = environment(root, { PATH: ['.', path.join(root, 'bin'), clean].join(path.delimiter),
    USER_API_CREDENTIAL: 'private', HOME: 'home', NODE_OPTIONS: 'ignored' });
  assert.deepEqual(env, { HOME: 'home', PATH: clean });
  assert.equal(relevant(root, path.join(root, '.claude/skills/demo/SKILL.md')), true);
  assert.equal(relevant(root, path.join(root, '.git/refs/heads/main')), true);
  for (const item of ['../outside', 'lib/.git/objects', 'node_modules/x', '.security-diff/projects/id/latest.html']) {
    assert.equal(relevant(root, path.join(root, item)), false);
  }
});

test('draft accepts only known rows, unique choices and explicit access decisions', async () => {
  const snapshot = {findings:[{id:'1', preview:true}, {id:'2'}]};
  const ask = {id:'1', choice:'preview', tests:true};
  for (const invalid of [[], [ask,ask], [{...ask,id:'missing'}], [{...ask,id:'2'}],
    [{...ask,choice:'fix'}], [{...ask,choice:'queue'}], [{...ask,tests:undefined}]]) {
    await assert.rejects(draft('/missing', snapshot, invalid), /decision/);
  }
});

test('only opens verified private project reports and rejects symlink redirection', async t => {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'sd-report-'));
  t.after(() => fs.rm(home, { recursive: true, force: true }));
  const inner = path.join(home, 'projects', 'abababababababab');
  await fs.mkdir(inner, { recursive: true });
  const file = path.join(inner, 'latest.html');
  await fs.writeFile(file, 'example');
  assert.equal(await report(file, home), file);
  await assert.rejects(report(path.join(home, 'latest.html'), home));
  await assert.rejects(report('https://example.invalid/', home));
  await assert.rejects(report(file, 'relative'));
  if (process.platform !== 'win32') {
    const redirect = path.join(home, 'projects', 'bbbbbbbbbbbbbbbb');
    await fs.symlink(inner, redirect);
    await assert.rejects(report(path.join(redirect, 'latest.html'), home));
  }
});

test('navigation rejects replaced files, including directory symlink swaps', async t => {
  const tmp = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'sd-location-')));
  t.after(() => fs.rm(tmp, { recursive: true, force: true }));
  const source = path.join(tmp, 'src');
  const file = path.join(source, 'main.ts');
  const snapshot = {...scan, root:tmp};
  await fs.mkdir(source);
  await fs.writeFile(file, 'fixture');
  assert.equal(await currentFile(snapshot, first), file);
  await assert.rejects(currentFile(snapshot, {...first}));
  await fs.rename(source, path.join(tmp, 'relocated'));
  await assert.rejects(currentFile(snapshot, first));
  if (process.platform !== 'win32') {
    await fs.symlink(path.join(tmp, 'relocated'), source);
    await assert.rejects(currentFile(snapshot, first));
  }
});

test('package verification pins the binary contents and rejects tampering', async t => {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'sd-exe-'));
  t.after(() => fs.rm(home, { recursive: true, force: true }));
  await fs.mkdir(path.join(home, 'bin'));
  const exe = path.join(home, 'bin', process.platform === 'win32' ? 'security-diff.exe' : 'security-diff');
  await fs.writeFile(exe, 'original');
  await fs.writeFile(path.join(home, 'bin', 'sha256'), createHash('sha256').update('original').digest('hex'));
  assert.equal(await binary(home), exe);
  await fs.writeFile(exe, 'bad');
  await assert.rejects(binary(home));
});

test('coalesces writes, suppresses stale results and preserves a pending explicit review', async () => {
  const commits = [];
  const runs = [];
  let release;
  const firstDone = new Promise(resolve => { release = resolve; });
  const queue = new Queue(async task => {
    runs.push(task);
    if (runs.length === 1) await firstDone;
    return runs.length;
  }, (n, task) => commits.push([n, task.manual, task.deep]));
  queue.schedule(true, true, 0);
  await delay(12);
  for (let n = 0; n < 40; n++) queue.schedule(false, false, 0);
  await delay(12);
  assert.equal(runs.length, 1);
  release();
  await delay(12);
  assert.equal(runs.length, 2);
  assert.deepEqual(commits, [[2, true, true]]);
  queue.dispose();
});

test('closing a workspace aborts in-flight work and never commits to disposed UI', async () => {
  let signal;
  let committed = false;
  const q = new Queue(async (_, s) => {
    signal = s;
    await new Promise(resolve => s.addEventListener('abort', resolve, { once: true }));
  }, () => { committed = true; });
  q.schedule(false, false, 0);
  await delay(12);
  q.dispose();
  await delay(1);
  assert(signal.aborted);
  assert(!committed);
});

test('a noisy subprocess failure yields an empty result, no raw stderr', async () => {
  let outcome = 1;
  const q = new Queue(async () => { throw Error('potential sensitive output'); }, value => { outcome = value; });
  q.schedule(false, false, 0);
  await delay(12);
  assert.equal(outcome, undefined);
});

test('pausing drops pending background work without disabling manual checks', async () => {
  const commits = [];
  const queue = new Queue(async task => task.manual, value => commits.push(value));
  queue.schedule(false, false, 1);
  queue.cancel();
  await delay(12);
  queue.schedule(true, false, 0);
  await delay(12);
  assert.deepEqual(commits, [true]);
  queue.dispose();
});
