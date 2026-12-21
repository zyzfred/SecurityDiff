'use strict';

// Loaded exclusively by scripts/smoke.py in a separate desktop test profile.
const vscode = require('vscode');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

async function until(test, label) {
  for (let i = 0; i < 100; i++) {
    try {
      if (await test()) return;
    } catch (err) {
      if (!/cancel/i.test(err.message)) throw err;
    }
    await wait(150);
  }
  throw new Error('Timed out: ' + label);
}

exports.run = async () => {
  const dir = process.env.SD_EDITOR_FIXTURE;
  assert.ok(dir && path.basename(dir) === '离线 project');
  assert.equal(vscode.workspace.workspaceFolders.length, 1);
  assert.equal(await fs.realpath(vscode.workspace.workspaceFolders[0].uri.fsPath), dir);
  if (process.env.SD_TEST_MODE === 'restricted') {
    assert.equal(vscode.workspace.isTrusted, false);
    await wait(1500);
    assert.equal(vscode.languages.getDiagnostics().some(([, ds]) => ds.some(d => d.source === 'Security Diff')), false);
    await assert.rejects(fs.stat(path.join(dir, '..', 'private')), {code: 'ENOENT'});
    await fs.writeFile(path.join(dir, '..', 'restricted'), 'ok');
    return;
  }
  assert.equal(vscode.workspace.isTrusted, true);
  const plugin = vscode.extensions.getExtension('security-diff.security-diff');
  assert.ok(plugin, 'registered extension');
  await plugin.activate();
  const src = vscode.Uri.file(path.join(dir, 'settings.ts'));
  const access = vscode.Uri.file(path.join(dir, 'access.json'));
  const rows = uri => vscode.languages.getDiagnostics(uri).filter(d => d.source === 'Security Diff');
  const doc = await vscode.workspace.openTextDocument(src);
  await vscode.window.showTextDocument(doc);
  await until(() => rows(src).some(d => d.code === 'SD.SECRET.002'), 'native alert');
  assert.equal(rows(src)[0].range.start.line, 0);
  assert(rows(access).some(d => d.code === 'SD.AUTH.002' && d.range.start.line === 2 &&
    d.message.includes('非成员') && d.message.includes('不允许 → 允许')));
  const actions = (uri, line=0) => vscode.commands.executeCommand('vscode.executeCodeActionProvider', uri,
    new vscode.Range(line, 0, line, 1), vscode.CodeActionKind.QuickFix.value);
  const lenses = uri => vscode.commands.executeCommand('vscode.executeCodeLensProvider', uri, 10);
  await until(async () => (await lenses(src)).some(l =>
    l.range.start.line === 0 && l.command?.command === 'securityDiff.decide'), 'long line CodeLens');
  const git = (await vscode.extensions.getExtension('vscode.git').activate()).getAPI(1);
  if (!git.getRepository(src)) await git.openRepository(vscode.workspace.workspaceFolders[0].uri);
  await until(() => git.getRepository(src), 'Git repository');
  const before = git.toGitUri(src, 'HEAD');
  await vscode.commands.executeCommand('vscode.diff', before, src, 'Security Diff fixture');
  await until(() => vscode.window.tabGroups.activeTabGroup.activeTab?.input instanceof vscode.TabInputTextDiff, 'Git diff');
  assert.equal(rows(before).length, 0);
  await until(async () => (await actions(src)).some(a => a.command?.command === 'securityDiff.copyFinding'),
    'copy fix quick action');
  await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(access));
  let choices = [];
  await until(async () => {
    choices = await actions(access, 2);
    return choices.some(a => a.command?.command === 'securityDiff.decide');
  }, 'preview permission choice');
  assert(!choices.some(a => a.command?.command === 'securityDiff.copyFinding'));
  const baseAccess = git.toGitUri(access, 'HEAD');
  await vscode.commands.executeCommand('vscode.diff', baseAccess, access, 'Permission comparison');
  await until(() => vscode.window.tabGroups.activeTabGroup.activeTab?.input instanceof vscode.TabInputTextDiff &&
    vscode.window.visibleTextEditors.some(e => e.document.uri.toString() === access.toString()), 'visible working side');
  assert.equal(rows(baseAccess).length, 0);
  await vscode.workspace.openTextDocument(baseAccess);
  const relevantHints = async uri => (await vscode.commands.executeCommand(
    'vscode.executeInlayHintProvider', uri, new vscode.Range(0, 0, 3, 1))).filter(h =>
      h.position.line === 2 && Array.isArray(h.label) && h.label.some(p => p.value.includes('非成员') && p.command));
  assert.equal((await relevantHints(baseAccess)).length, 0);
  await until(async () => (await relevantHints(access)).length === 1, 'clickable impact on modified side');
  // Cancel the real picker after moving to the download line, never accept the
  // copy action in a real host. Clipboard effects are tested with a mock only.
  const choosing = vscode.commands.executeCommand('securityDiff.locate', access);
  await until(() => vscode.window.visibleTextEditors.some(e =>
    e.document.uri.toString() === access.toString() && e.selection.active.line === 2), 'jump to permission line');
  await wait(180);
  await vscode.commands.executeCommand('workbench.action.closeQuickOpen');
  await Promise.race([choosing, wait(3000).then(() => {throw Error('picker did not close')})]);
  assert(vscode.window.tabGroups.activeTabGroup.activeTab.input instanceof vscode.TabInputTextDiff);
  // Simulate an external agent fixing a file on disk. Never touch the real clipboard.
  await fs.writeFile(src.fsPath, 'export const field = process.env.PUBLIC_TITLE;\n');
  await until(() => !rows(src).length && rows(access).length, 'updated results after disk write');
  await fs.writeFile(path.join(dir, 'another.ts'), 'export const field = process.env.NEXT_PUBLIC_ADMIN_TOKEN;\n');
  await until(() => rows(vscode.Uri.file(path.join(dir, 'another.ts'))).length, 'untracked file');
  await vscode.commands.executeCommand('securityDiff.open');
  await until(() => vscode.window.tabGroups.all.flatMap(g => g.tabs)
    .some(t => t.input instanceof vscode.TabInputWebview && t.input.viewType.includes('securityDiff.review') &&
      t.label.includes('Security Diff · 2 · ')), 'embedded report and webview handshake');
  await wait(400);
  await fs.writeFile(path.join(dir, '..', 'trusted'), 'ok');
};
