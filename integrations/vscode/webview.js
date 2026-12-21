'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');
const runtime = require('./runtime');

// A cache entry is data, never executable markup. All scripts and styles live in
// the installed VSIX and are protected by the exact hashes in the packaged CSP.
function extract(page, expected) {
  const raw = /<script type="application\/json" id="data">([^<]*)<\/script>/.exec(page);
  if (!raw) throw Error('data');
  const data = JSON.parse(raw[1]);
  if (data.archived || data.r?.id !== expected.id || data.r.created !== expected.created ||
      JSON.stringify(data.r.findings) !== JSON.stringify(expected.findings) ||
      typeof data.header !== 'string' || typeof data.tasks !== 'object') throw Error('changed');
  return data;
}

function render(template, data, focus) {
  const payload = JSON.stringify({ ...data, focus }).replace(/</g, '\\u003c');
  return template.replace('@DATA@', () => payload);
}

function allowedDraft(data, text) {
  if (typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > 32000) return false;
  const [header, ...items] = text.split('\n\n');
  if (header !== data.header || !items.length) return false;
  const allowed = new Map();
  for (const f of data.r.findings) {
    const fields = data.tasks[f.id];
    for (const key of f.preview ? ['preview', 'both'] : ['fix']) {
      for (const item of fields[key]) if (item) allowed.set(item, f.id);
    }
  }
  return items.every(x => allowed.has(x)) && new Set(items.map(x => allowed.get(x))).size === items.length;
}

async function dataFor(snapshot) {
  const filename = await runtime.reportFor(snapshot);
  if ((await fs.stat(filename)).size > 32 * 1024 * 1024) throw Error('report');
  return extract(await fs.readFile(filename, 'utf8'), snapshot);
}

class ReviewPanel {
  constructor(vscode, workspace, extensionPath) {
    this.host = vscode;
    this.ws = workspace;
    this.template = path.join(extensionPath, 'panel.html');
  }

  async show(snapshot, reveal, focus) {
    if (!reveal && !this.panel) return;
    if (this.panel && !reveal && snapshot.id !== this.data?.r.id) {
      // Preserve the draft and selection during background scans. No new
      // report contents leave the host before the user switches.
      if (!this.waiting) {
        this.waiting = true;
        this.panel.title = 'Security Diff · 新结果 · ' + this.ws.folder.name;
        await this.panel.webview.postMessage({changed: true});
      }
      return;
    }
    if (this.panel && !this.waiting && snapshot.id === this.data?.r.id) {
      if (reveal) this.panel.reveal();
      if (focus) await this.panel.webview.postMessage({focus});
      return;
    }
    const [template, data] = await Promise.all([fs.readFile(this.template, 'utf8'), dataFor(snapshot)]);
    if (this.ws.value !== snapshot || this.ws.queue.closed || !this.host.workspace.isTrusted) return;
    if (!this.panel) {
      if (!reveal) return;
      this.panel = this.host.window.createWebviewPanel('securityDiff.review',
        'Security Diff · ' + this.ws.folder.name, this.host.ViewColumn.Beside,
        {enableScripts: true, enableCommandUris: false, enableForms: false, localResourceRoots: [],
          retainContextWhenHidden: true});
      this.panel.onDidDispose(() => {
        this.controller?.abort();
        this.panel = this.data = undefined;
      });
      this.panel.webview.onDidReceiveMessage(message => this.handle(message));
    } else if (reveal) this.panel.reveal();
    this.waiting = false;
    this.data = data;
    this.panel.webview.html = render(template, data, focus);
  }

  async handle(message) {
    const snapshot = this.ws.value;
    const panel = this.panel;
    if (!panel || !this.data || !this.host.workspace.isTrusted || !Number.isSafeInteger(message?.request)) return;
    const respond = response => this.panel === panel && panel.webview.postMessage({request: message.request, response});
    const fail = reason => respond({ok: false, message: reason});
    const {action, reportId} = message;
    if (action === 'capabilities' && this.data.r.id === reportId) {
      panel.title = 'Security Diff · ' + this.data.r.findings.length + ' · ' + this.ws.folder.name;
      return respond({codex: false});
    }
    if (!panel.active) return fail('请先返回当前报告。');
    if (action === 'latest') {
      if (!this.waiting || reportId !== this.data.r.id) return;
      if (snapshot) {
        try { await this.show(snapshot, true); }
        catch { this.ws.invalidate(true, this.ws.deep); }
      } else this.ws.invalidate(true, this.ws.deep);
      return;
    }
    if (action === 'rescan') {
      this.waiting = true;
      this.ws.invalidate(true, this.ws.deep);
      return respond({ok: true, message: '正在本地复查…'});
    }
    if (!snapshot || snapshot.id !== reportId || reportId !== this.data.r.id || this.ws.hasUnsaved(snapshot.findings))
      return fail('文件已变化，请保存并重新检查。');
    try {
      if (action === 'copy' && !this.controller && allowedDraft(this.data, message.text)) {
        const controller = this.controller = new AbortController();
        try {
          const exe = await this.ws.executable();
          const text = await runtime.draft(exe, snapshot, message.items, controller.signal);
          if (text !== message.text || this.ws.value !== snapshot || this.panel !== panel ||
              !panel.active || !this.host.workspace.isTrusted || this.ws.hasUnsaved(snapshot.findings))
            return fail('文件已变化，请保存并重新检查。');
          await this.host.env.clipboard.writeText(text);
          return respond({ok: true});
        } finally { if (this.controller === controller) this.controller = undefined; }
      }
      if (['memory', 'forget'].includes(action) && !this.controller) {
        this.controller = new AbortController();
        try {
          const exe = await this.ws.executable();
          if (this.ws.value !== snapshot || this.panel !== panel) return fail('报告已更新。');
          const reply = await runtime.memory(exe, snapshot, message, this.controller.signal);
          respond(reply);
          if (reply.ok && this.ws.value === snapshot) this.ws.invalidate(true, this.ws.deep);
          return;
        } finally { this.controller = undefined; }
      }
      return fail('操作无效，或草稿太长，请分批选择。');
    } catch { return fail('报告已过期或无法核对，未执行操作。请重新检查。'); }
  }

  dispose() { this.panel?.dispose(); }
}

module.exports = { ReviewPanel, extract, render, allowedDraft, dataFor };
