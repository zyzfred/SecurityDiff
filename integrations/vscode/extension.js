'use strict';

const vscode = require('vscode');
const path = require('node:path');
const runtime = require('./runtime');
const ui = require('./presentation');
const {ReviewPanel} = require('./webview');

const levels = { high: vscode.DiagnosticSeverity.Error,
  medium: vscode.DiagnosticSeverity.Warning, low: vscode.DiagnosticSeverity.Information };
const auto = () => vscode.workspace.getConfiguration('securityDiff').get('autoScan', true);
const inline = () => vscode.workspace.getConfiguration('securityDiff').get('inline', true);
const available = () => vscode.workspace.isTrusted && !vscode.env.remoteName;
const key = uri => uri.toString();
const warnStale = () => vscode.window.showWarningMessage('文件或报告已经变化，请保存并重新检查。');
const entries = groups => [...groups.values()];
const location = f => ui.clean(f.path) + ':' + f.line;
const applied = (ws, snapshot) => available() && snapshot && ws.value === snapshot && !ws.queue.closed;

function message(f) {
  return [...new Set([ui.effect(f), ui.transition(f), f.impact?.hint || f.detail].filter(Boolean))].join('\n');
}

class Workspace {
  constructor(folder, executable, extensionPath, refresh) {
    this.folder = folder;
    this.root = folder.uri.fsPath;
    this.executable = executable;
    this.refresh = refresh;
    this.review = new ReviewPanel(vscode, this, extensionPath);
    this.results = new Map();
    this.diagnostics = vscode.languages.createDiagnosticCollection('Security Diff');
    this.queue = new runtime.Queue(async (task, signal) => {
      if (!available()) return;
      this.busy = true;
      this.refresh();
      return runtime.scan(await executable(), this.root, task.deep, signal);
    }, (result, task) => this.commit(result, task));
    this.watcher = vscode.workspace.createFileSystemWatcher(new vscode.RelativePattern(folder, '**/*'));
    const changed = uri => {
      if (runtime.relevant(this.root, uri.fsPath)) this.invalidate();
    };
    this.watcher.onDidCreate(changed);
    this.watcher.onDidChange(changed);
    this.watcher.onDidDelete(changed);
    if (auto()) this.invalidate();
  }

  dispose() {
    this.queue.dispose();
    this.review.dispose();
    this.copying?.abort();
    this.watcher.dispose();
    this.diagnostics.dispose();
  }

  invalidate(manual = false, deep = false) {
    this.copying?.abort();
    if (this.value) {
      this.value = undefined;
      this.results.clear();
      this.diagnostics.clear();
      this.refresh();
    }
    if (manual || auto() || this.queue.pending || (this.queue.worker && !this.queue.worker.signal.aborted))
      this.queue.schedule(manual, deep, manual ? 0 : 750);
  }

  commit(value, task) {
    if (!available()) return;
    this.busy = false;
    this.failed = !value;
    if (!value) {
      this.refresh();
      if (task.manual) vscode.window.showWarningMessage('Security Diff 检查失败。请确认平台与安装包匹配，且工作区可读。');
      return;
    }
    this.value = value;
    this.deep = task.deep;
    for (const f of value.findings) {
      const uri = vscode.Uri.file(path.join(this.root, f.path));
      if (!this.results.has(key(uri))) this.results.set(key(uri), { uri, list: [] });
      this.results.get(key(uri)).list.push(f);
    }
    const dirty = new Set(vscode.workspace.textDocuments.filter(d => d.isDirty).map(d => key(d.uri)));
    const batch = [];
    for (const [id, item] of this.results) {
      if (dirty.has(id)) continue;
      batch.push([item.uri, item.list.map(f => {
        const d = new vscode.Diagnostic(new vscode.Range(f.line - 1, 0, f.line - 1, 1024),
          message(f), levels[f.severity]);
        d.code = f.rule;
        d.source = 'Security Diff';
        return d;
      })]);
    }
    this.diagnostics.set(batch);
    this.refresh();
    if (task.manual || this.review.panel) this.open(undefined, task.manual);
  }

  async open(focus, reveal = true) {
    if (!this.value) return this.invalidate(true);
    try {
      await this.review.show(this.value, reveal, focus);
    } catch {
      if (reveal) vscode.window.showWarningMessage('本地报告已更新或无法读取，请复查变更。');
    }
  }

  hasUnsaved(items) {
    const dirty = new Set(vscode.workspace.textDocuments.filter(d => d.isDirty).map(d => key(d.uri)));
    return items.some(f => dirty.has(key(vscode.Uri.file(path.join(this.root, f.path)))));
  }

  async copy(items, snapshot, choice = 'fix') {
    const current = () => applied(this, snapshot) && !this.hasUnsaved(items);
    if (!current()) return warnStale();
    if (!items.length || this.copying) return;
    const controller = this.copying = new AbortController();
    try {
      const decisions = items.map(f => ({id: f.id, choice, tests: true}));
      const text = await runtime.draft(await this.executable(), snapshot, decisions, controller.signal);
      if (!current()) return warnStale();
      await vscode.env.clipboard.writeText(text);
      vscode.window.setStatusBarMessage('已复制 ' + items.length + ' 项草稿，尚未发送', 3500);
    } catch {
      if (!this.queue.closed) vscode.window.showWarningMessage('未复制草稿。请保存文件、复查变更或拆分任务。');
    } finally { this.copying = undefined; }
  }

  async select() {
    if (!this.value) return this.invalidate(true);
    const snapshot = this.value;
    const rows = snapshot.findings.filter(f => !f.preview && f.prompt);
    if (rows.length === 0) return this.open();
    const choices = await vscode.window.showQuickPick(rows.map(f => ({
      label: ui.effect(f), description: location(f), detail: ui.clean(f.fix), f
    })), { canPickMany: true, title: '选择并复制修复草稿', placeHolder: '权限变化请单独确认范围' });
    if (choices?.length) await this.copy(choices.map(c => c.f), snapshot);
  }

  // Keep an already open comparison in place. Do not jump out to a normal
  // editor when its modified side is available.
  async decide(f, snapshot) {
    if (!applied(this, snapshot) || this.hasUnsaved([f])) return warnStale();
    try { await runtime.currentFile(snapshot, f); }
    catch { return warnStale(); }
    if (!applied(this, snapshot)) return warnStale();
    const uri = vscode.Uri.file(path.join(this.root, f.path));
    let editor = vscode.window.visibleTextEditors.find(e => key(e.document.uri) === key(uri));
    if (!editor) {
      try { editor = await vscode.window.showTextDocument(uri, {preview: true}); }
      catch { return warnStale(); }
    }
    if (!applied(this, snapshot) || editor.document.isDirty || f.line > editor.document.lineCount) return warnStale();
    const line = editor.document.lineAt(f.line - 1);
    editor.selection = new vscode.Selection(line.range.start, line.range.start);
    editor.revealRange(line.range, vscode.TextEditorRevealType.InCenterIfOutsideViewport);
    const selected = await vscode.window.showQuickPick(ui.choices(f), {
      title: ui.effect(f), placeHolder: ui.transition(f) || location(f),
      matchOnDetail: true, matchOnDescription: true
    });
    if (!selected) return;
    if (!applied(this, snapshot)) return warnStale();
    if (selected.choice === 'report') return this.open(f.id);
    return this.copy([f], snapshot, selected.choice);
  }
}

function activate(context) {
  const folders = new Map();
  let executable, previousContext, redraw;
  const getBinary = () => executable ||= runtime.binary(context.extensionPath).catch(error => {
    executable = undefined;
    throw error;
  });
  const find = uri => {
    if (uri?.scheme !== 'file') return;
    const wf = vscode.workspace.getWorkspaceFolder(uri);
    return wf && folders.get(key(wf.uri));
  };
  const rows = doc => doc && !doc.isDirty && available() ?
    find(doc.uri)?.results.get(key(doc.uri))?.list || [] : [];
  const lensChanged = new vscode.EventEmitter();
  const endNote = vscode.window.createTextEditorDecorationType({
    after: {margin:'0 0 0 1.25em'}, rangeBehavior:vscode.DecorationRangeBehavior.ClosedClosed
  });
  const status = vscode.window.createStatusBarItem('securityDiff.changes', vscode.StatusBarAlignment.Left, 45);
  status.name = 'Security Diff';
  status.command = 'securityDiff.locate';

  function contextFor(uri) {
    const id = key(uri);
    const diff = vscode.window.tabGroups.all.some(g => {
      const input = g.activeTab?.input;
      return input instanceof vscode.TabInputTextDiff && key(input.modified) === id;
    });
    const settings = vscode.workspace.getConfiguration('editor', uri);
    return {diff, hints: settings.get('inlayHints.enabled', 'on') === 'on',
      lens: settings.get('codeLens', true) &&
      (!diff || vscode.workspace.getConfiguration('diffEditor', uri).get('codeLens', false))};
  }

  function present(doc) {
    const findings = rows(doc);
    if (!findings.length || !inline()) return [];
    const opts = contextFor(doc.uri);
    const result = [];
    for (const [number, hits] of ui.group(findings)) {
      if (number > doc.lineCount) continue;
      const line = doc.lineAt(number - 1);
      result.push({line, hits, ...ui.linePlan(line.text, hits, opts)});
    }
    return result;
  }

  // One global indicator, even with multiple roots. Give narrow split diffs a
  // second place to read the current impact when there is no room at line end.
  function updateStatus() {
    const list = entries(folders);
    const input = vscode.window.tabGroups.activeTabGroup.activeTab?.input;
    const diff = input instanceof vscode.TabInputTextDiff;
    const editor = diff ? vscode.window.visibleTextEditors.find(e =>
      key(e.document.uri) === key(input.modified)) : vscode.window.activeTextEditor;
    const current = rows(editor?.document);
    const has = !!current.length;
    if (has !== previousContext) {
      previousContext = has;
      vscode.commands.executeCommand('setContext', 'securityDiff.fileHasFindings', has);
    }
    const total = list.reduce((n, ws) => n + (ws.value?.findings.length || 0), 0);
    const lead = current.find(f => f.line === editor?.selection.active.line + 1) || current[0];
    const fallback = lead && !diff && lead.line <= editor.document.lineCount &&
      ui.linePlan(editor.document.lineAt(lead.line-1).text, [lead], contextFor(editor.document.uri)).fallback;
    const text = ui.statusText(total, {
      failed: list.some(ws => ws.failed), partial: list.some(ws => ws.value?.partial),
      busy: list.some(ws => ws.busy), active: diff || fallback ? lead : undefined, diff: diff && !!find(input.modified)
    });
    if (!available() || !text) return status.hide();
    status.text = text;
    status.tooltip = lead ? ui.effect(lead) + '\n定位安全变化并选择处理方式' : '查看安全变化与检查范围';
    status.show();
  }

  function refresh() {
    if (redraw) return;
    redraw = setTimeout(() => {
      redraw = undefined;
      for (const editor of vscode.window.visibleTextEditors) {
        if (editor.document.uri.scheme !== 'file') continue;
        const marks = [];
        for (const {line, hits, note} of present(editor.document)) {
          if (!note) continue;
          marks.push({range: new vscode.Range(line.range.end, line.range.end),
            renderOptions:{after:{contentText:note, color:new vscode.ThemeColor(
              hits[0].severity === 'high' ? 'editorWarning.foreground' : 'editorCodeLens.foreground')}}});
        }
        editor.setDecorations(endNote, marks);
      }
      lensChanged.fire();
      updateStatus();
    }, 45);
  }

  const sync = () => {
    const active = new Set();
    for (const f of vscode.workspace.workspaceFolders || []) {
      if (!available() || f.uri.scheme !== 'file') continue;
      const id = key(f.uri);
      active.add(id);
      if (!folders.has(id)) folders.set(id, new Workspace(f, getBinary, context.extensionPath, refresh));
    }
    for (const [id, ws] of folders) {
      if (!active.has(id)) { ws.dispose(); folders.delete(id); }
    }
    refresh();
  };
  const choose = async (id, callback) => {
    if (!available() || !folders.size) return vscode.window.showWarningMessage('请打开受信任的本地工作区。');
    if (typeof id === 'string') return folders.has(id) ? callback(folders.get(id)) : undefined;
    let ws = find(id?.rootUri || vscode.window.activeTextEditor?.document.uri);
    if (id?.rootUri && !ws) return;
    if (!ws && folders.size === 1) ws = folders.values().next().value;
    if (!ws) {
      const folder = await vscode.window.showWorkspaceFolderPick({ placeHolder: '选择本地项目' });
      ws = folder && folders.get(key(folder.uri));
    }
    if (ws) return callback(ws);
  };
  const locate = async uri => {
    if (!available()) return;
    const input = vscode.window.tabGroups.activeTabGroup.activeTab?.input;
    if (uri?.scheme === 'git' && input instanceof vscode.TabInputTextDiff && key(input.original) === key(uri))
      uri = input.modified;
    const all = entries(folders);
    const working = uri?.scheme === 'file' && find(uri);
    if (uri?.scheme && !working) return;
    const targets = working ? [working] : all;
    const items = [];
    for (const ws of targets) {
      const snapshot = ws.value;
      const hits = working ? ws.results.get(key(uri))?.list : snapshot?.findings;
      for (const f of hits || []) {
        items.push({label:ui.effect(f), description:location(f), detail:ui.transition(f) || ui.clean(f.impact?.hint),
          ws, f, snapshot});
      }
    }
    if (!items.length) return choose(working && key(working.folder.uri), ws => ws.open());
    if (items.length === 1 && targets.length === 1) return items[0].ws.decide(items[0].f, items[0].snapshot);
    items.sort((a,b) => ui.priority(a.f,b.f));
    if (all.length > 1) for (const row of items) row.description = ui.clean(row.ws.folder.name) + ' / ' + row.description;
    const count = items.length;
    items.push({label:'',kind:vscode.QuickPickItemKind.Separator});
    for (const ws of targets) items.push({label:'$(open-preview) 查看完整报告', description:ui.clean(ws.folder.name), ws});
    const selected = await vscode.window.showQuickPick(items, {title:'Security Diff · ' + count + ' 项变化',
      placeHolder:'选择要定位的问题', matchOnDescription:true, matchOnDetail:true});
    if (selected?.f) return selected.ws.decide(selected.f, selected.snapshot);
    if (selected?.ws && !selected.ws.queue.closed) return selected.ws.open();
  };

  const command = (name, fn) => vscode.commands.registerCommand('securityDiff.' + name, fn);
  const executeFor = fn => (folder, revision, reportId, id) => {
    const ws = folders.get(folder);
    if (!ws || ws.queue.revision !== revision || ws.value?.id !== reportId) return warnStale();
    const f = ws.value.findings.find(f => f.id === id);
    if (f) return fn(ws, f, ws.value);
  };
  const argsFor = (ws, f) => [key(ws.folder.uri), ws.queue.revision, ws.value.id, f.id];
  const target = (uri, hits, title) => hits.length === 1 ?
    {title, command:'securityDiff.decide', arguments:argsFor(find(uri), hits[0])} :
    {title, command:'securityDiff.locate', arguments:[uri]};
  context.subscriptions.push(
    { dispose() {
      clearTimeout(redraw);
      for (const ws of folders.values()) ws.dispose();
      folders.clear();
      vscode.commands.executeCommand('setContext', 'securityDiff.fileHasFindings', false);
    } },
    endNote, status, lensChanged,
    vscode.window.onDidChangeVisibleTextEditors(refresh),
    vscode.window.onDidChangeActiveTextEditor(refresh),
    vscode.window.tabGroups.onDidChangeTabs(refresh),
    vscode.window.onDidChangeTextEditorSelection(() => {
      if (vscode.window.tabGroups.activeTabGroup.activeTab?.input instanceof vscode.TabInputTextDiff)
        updateStatus();
    }),
    vscode.workspace.onDidGrantWorkspaceTrust(sync),
    vscode.workspace.onDidChangeWorkspaceFolders(sync),
    vscode.workspace.onDidChangeConfiguration(e => {
      if (e.affectsConfiguration('securityDiff.autoScan')) {
        for (const ws of folders.values()) {
          if (auto()) ws.invalidate();
          else { ws.queue.cancel(); ws.busy = false; }
        }
      }
      refresh();
    }),
    vscode.workspace.onDidSaveTextDocument(d => {
      const ws = find(d.uri);
      if (ws && runtime.relevant(ws.root, d.uri.fsPath)) ws.invalidate();
    }),
    vscode.workspace.onDidChangeTextDocument(({document}) => {
      const ws = find(document.uri);
      if (ws?.results.has(key(document.uri))) {
        if (document.isDirty && ws.diagnostics.has(document.uri)) {
          ws.diagnostics.delete(document.uri);
          refresh();
        } else if (!document.isDirty && !ws.diagnostics.has(document.uri)) ws.invalidate();
      }
    }),
    command('scan', () => choose(null, ws => ws.invalidate(true))),
    command('deepScan', () => choose(null, ws => ws.invalidate(true, true))),
    command('select', () => choose(null, ws => ws.select())),
    command('open', (id, focus) => choose(id, ws => ws.open(
      typeof focus === 'string' && ws.value?.findings.some(f => f.id === focus) ? focus : undefined))),
    command('locate', locate),
    command('decide', executeFor((ws, f, r) => ws.decide(f, r))),
    command('copyFinding', executeFor((ws, f, r) => !f.preview && ws.copy([f], r))),
    vscode.languages.registerInlayHintsProvider({scheme:'file'}, {
      onDidChangeInlayHints: lensChanged.event,
      provideInlayHints(document, range) {
        return present(document).filter(p => p.hint && range.contains(p.line.range.end)).map(({line,hits,hint}) => {
          const part = new vscode.InlayHintLabelPart(hint);
          part.command = target(document.uri, hits, '选择安全变化的处理方式');
          const item = new vscode.InlayHint(line.range.end, [part]);
          item.paddingLeft = true;
          return item;
        });
      }
    }),
    vscode.languages.registerCodeLensProvider({scheme:'file'}, {
      onDidChangeCodeLenses: lensChanged.event,
      provideCodeLenses(document) {
        return present(document).filter(p => p.lens).map(({line, hits, lens}) => new vscode.CodeLens(
          new vscode.Range(line.range.start, line.range.start), target(document.uri,hits,lens)));
      }
    }),
    vscode.languages.registerCodeActionsProvider({ scheme: 'file' }, {
      provideCodeActions(document, range) {
        const ws = find(document.uri);
        const hits = rows(document).filter(f => f.line - 1 >= range.start.line && f.line - 1 <= range.end.line);
        if (!hits.length) return [];
        const action = (title, command, args) => {
          const a = new vscode.CodeAction('Security Diff · ' + title, vscode.CodeActionKind.QuickFix);
          a.command = { title: a.title, command: 'securityDiff.' + command, arguments: args };
          return a;
        };
        const list = hits.map(f => f.preview ? action('选择分享范围', 'decide', argsFor(ws,f)) :
          action('复制修复草稿 · ' + ui.effect(f), 'copyFinding', argsFor(ws,f)));
        list.push(action('查看报告与批量处理', 'open', [key(ws.folder.uri), (hits.find(f=>f.preview)||hits[0]).id]));
        return list;
      }
    }, { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] })
  );
  sync();
}

module.exports = { activate };
