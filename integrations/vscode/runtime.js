'use strict';

const { execFile } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');

const exec = promisify(execFile);
const severity = new Set(['high', 'medium', 'low']);
const ignored = /(^|[\\/])(\.git|\.hg|\.svn|\.idea|\.security-diff|\.tooling|node_modules|\.pnpm-store|\.yarn|\.venv|venv|\.gradle|\.cache|__pycache__|vendor|target|build|dist|coverage|\.next|\.mypy_cache|\.pytest_cache|DerivedData)([\\/]|$)/;

// Never accept a command, executable, prompt or report path from workspace settings.
function inside(base, target) {
  const rel = path.relative(base, target);
  return !path.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + path.sep);
}

function relevant(base, target) {
  const rel = path.relative(base, target);
  return inside(base, target) && (!ignored.test(rel) || /^\.git[\\/](HEAD$|refs[\\/]heads[\\/])/.test(rel));
}

// Resolve again on user navigation. A file can be removed or replaced by a
// symlink between receiving the scan and selecting it in the issue picker.
async function currentFile(snapshot, finding) {
  const file = path.resolve(snapshot.root, finding.path);
  if (!inside(snapshot.root, file) || !snapshot.findings.includes(finding) ||
      !(await fs.lstat(file)).isFile() || path.relative(file, await fs.realpath(file))) throw Error('source');
  return file;
}

async function binary(extensionPath) {
  const folder = path.join(extensionPath, 'bin');
  const exe = path.join(folder, process.platform === 'win32' ? 'security-diff.exe' : 'security-diff');
  const stat = await fs.lstat(exe);
  if (!stat.isFile() || (await fs.lstat(folder)).isSymbolicLink()) throw Error('binary');
  const expected = (await fs.readFile(path.join(folder, 'sha256'), 'utf8')).trim();
  const actual = createHash('sha256').update(await fs.readFile(exe)).digest('hex');
  if (actual !== expected) throw Error('checksum');
  // Some VSIX installers drop executable mode bits when unpacking.
  if (process.platform !== 'win32' && !(stat.mode & 0o100)) await fs.chmod(exe, 0o700);
  return exe;
}

function environment(root, base = process.env) {
  const env = {};
  for (const key of ['HOME', 'USERPROFILE', 'SystemRoot', 'WINDIR', 'LOCALAPPDATA',
    'APPDATA', 'TMPDIR', 'TMP', 'TEMP', 'LANG', 'XDG_CACHE_HOME', 'SECURITY_DIFF_HOME',
    'SECURITY_DIFF_SEMGREP', 'SECURITY_DIFF_TRIVY', 'SECURITY_DIFF_TRIVY_CACHE',
    'SECURITY_DIFF_OPENSCA', 'SECURITY_DIFF_OPENSCA_DB']) {
    if (base[key]) env[key] = base[key];
  }
  env.PATH = (base.PATH || '').split(path.delimiter)
    .filter(p => path.isAbsolute(p) && !inside(root, p)).join(path.delimiter);
  return env;
}

function parse(stdout, root) {
  const r = JSON.parse(stdout);
  if (r?.version !== 1 || !r.id || typeof r.root !== 'string' ||
      path.resolve(r.root) !== path.resolve(root) || !Array.isArray(r.findings)) throw Error('version');
  for (const f of r.findings) {
    if (typeof f.path !== 'string' || !f.path || path.isAbsolute(f.path) ||
        /[\\:\p{Cc}\p{Cf}]/u.test(f.path) || f.path.split('/').some(x => !x || x === '..' || x === '.') ||
        !inside(root, path.resolve(root, f.path)) || !Number.isSafeInteger(f.line) || f.line < 1 ||
        !severity.has(f.severity) || ![f.id, f.rule, f.title].every(x => typeof x === 'string' && x)) {
      throw Error('finding');
    }
  }
  return r;
}

async function scan(exe, folder, deep, signal) {
  const root = await fs.realpath(folder);
  if (process.env.SECURITY_DIFF_HOME && inside(root, path.resolve(process.env.SECURITY_DIFF_HOME))) {
    throw Error('cache in workspace');
  }
  const args = ['scan', '--root', root, '--format', 'json', '--report', 'auto'];
  if (deep) args.push('--engines', 'semgrep,trivy,opensca');
  const out = await exec(exe, args, {
    cwd: path.dirname(exe), env: environment(root), signal,
    timeout: deep ? 180000 : 30000, maxBuffer: 16 * 1024 * 1024,
    shell: false, windowsHide: true, killSignal: 'SIGKILL'
  });
  return parse(out.stdout, root);
}

// Keep the action name, workspace and report path under extension control.
// A command can carry a choice, never an arbitrary string for the clipboard.
async function actionFor(exe, snapshot, action, items, signal) {
  const file = await reportFor(snapshot);
  const child = exec(exe, ['action', '--root', snapshot.root, '--report', file], {
    cwd: path.dirname(exe), env: environment(snapshot.root), signal, timeout: 65000,
    maxBuffer: 64 * 1024, shell: false, windowsHide: true, killSignal: 'SIGKILL'
  });
  child.child.stdin.on('error', () => {});
  child.child.stdin.end(JSON.stringify({action, reportId: snapshot.id, items}));
  return JSON.parse((await child).stdout);
}

async function memory(exe, snapshot, message, signal) {
  const { action, items, reportId } = message;
  const item = items?.[0];
  if (reportId !== snapshot.id || !['memory', 'forget'].includes(action) ||
      !Array.isArray(items) || items.length !== 1 || !item ||
      !snapshot.findings.some(f => f.id === item.id && f.preview) ||
      (action === 'memory' && !['preview', 'both'].includes(item.choice))) throw Error('decision');
  const out = await actionFor(exe, snapshot, action, [{
    id: item.id, choice: action === 'memory' ? item.choice : 'forget', tests: !!item.tests
  }], signal);
  return {ok: out.ok === true, message: out.message};
}

async function draft(exe, snapshot, decisions, signal) {
  if (!Array.isArray(decisions) || !decisions.length || decisions.length > 1000) throw Error('decision');
  const labels = new Map(snapshot.findings.map(f => [f.id, f]));
  const items = decisions.map(d => {
    const f = labels.get(d?.id);
    if (!f || typeof d.tests !== 'boolean' ||
        !(f.preview ? ['preview', 'both'].includes(d.choice) : d.choice === 'fix')) throw Error('decision');
    labels.delete(d.id);
    return {id: f.id, choice: d.choice, tests: d.tests};
  });
  const out = await actionFor(exe, snapshot, 'draft', items, signal);
  if (!out.ok || typeof out.text !== 'string' || !out.text.trim() || Buffer.byteLength(out.text) > 32000)
    throw Error('draft');
  return out.text;
}

async function report(file, home = process.env.SECURITY_DIFF_HOME || path.join(os.homedir(), '.security-diff')) {
  if (!file || !path.isAbsolute(home) || !path.isAbsolute(file)) throw Error('path');
  const base = path.join(home, 'projects');
  const rel = path.relative(base, file);
  if (!/^[a-f0-9]{16}[\\/]latest\.html$/.test(rel) || !(await fs.lstat(file)).isFile()) throw Error('file');
  if (path.relative(await fs.realpath(home), await fs.realpath(file)) !== path.join('projects', rel)) throw Error('link');
  return file;
}

async function reportFor(snapshot) {
  const file = await report(snapshot.reportPath);
  const key = createHash('sha256').update(snapshot.root).update('\0').digest('hex').slice(0, 16);
  if (path.basename(path.dirname(file)) !== key) throw Error('workspace');
  return file;
}

// At most one active process and one trailing request per folder. An intervening
// write invalidates a completed scan, even if the next scan is still debouncing.
class Queue {
  constructor(run, commit) {
    this.run = run;
    this.commit = commit;
    this.revision = 0;
  }
  schedule(manual = false, deep = false, delay = 750) {
    if (this.closed) return;
    this.revision++;
    this.pending = { manual: manual || !!this.pending?.manual, deep: deep || !!this.pending?.deep };
    clearTimeout(this.timer);
    this.timer = setTimeout(() => { this.timer = undefined; this.flush(); }, delay);
  }
  async flush() {
    if (this.closed || this.worker || !this.pending || this.timer) return;
    const task = this.pending;
    this.pending = undefined;
    const revision = this.revision;
    this.worker = new AbortController();
    let result;
    try { result = await this.run(task, this.worker.signal); } catch { /* Never log raw child output. */ }
    this.worker = undefined;
    if (this.closed) return;
    if (revision === this.revision) {
      this.commit(result, task);
    } else if (task.manual && this.pending) {
      this.pending.manual = true;
      this.pending.deep ||= task.deep;
    }
    this.flush();
  }
  cancel() {
    this.revision++;
    this.pending = undefined;
    clearTimeout(this.timer);
    this.timer = undefined;
    this.worker?.abort();
  }
  dispose() {
    this.closed = true;
    this.cancel();
  }
}

module.exports = { binary, currentFile, environment, parse, Queue, relevant, report, reportFor, scan, memory, draft };
