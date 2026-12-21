'use strict';

// Explicitly invoked with a locally built engine. Runs offline in synthetic roots.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const runtime = require('../runtime');
const {allowedDraft, dataFor, ReviewPanel} = require('../webview');

async function main() {
  if (!process.argv[2]) throw Error('Usage: node test/native.cjs /path/to/security-diff');
  const exe = await fs.realpath(process.argv[2]);
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'sd-editor-'));
  process.env.SECURITY_DIFF_HOME = path.join(tmp, 'private');
  try {
    const a = path.join(tmp, 'workspace A');
    const b = path.join(tmp, 'workspace B');
    const shared = {preview:['member', 'link'], download:['member', 'link']};
    for (const root of [a,b]) {
      await fs.mkdir(root);
      await fs.writeFile(path.join(root, 'access.json'), JSON.stringify(shared));
    }
    const first = await runtime.scan(exe, a);
    const second = await runtime.scan(exe, b);
    assert.notEqual(first.reportPath, second.reportPath);
    const data = await dataFor(first);
    const f = first.findings.find(f => f.preview);
    assert(f);
    const text = [data.header, data.tasks[f.id].preview[1]].join('\n\n');
    assert(allowedDraft(data, text));
    const decision = {action:'memory', reportId:first.id, items:[{id:f.id, choice:'preview', tests:true}]};
    const items = decision.items;
    assert.equal(await runtime.draft(exe, first, items), text);
    assert.equal(await runtime.draft(exe, first, [{id:f.id, choice:'both', tests:true}]),
      [data.header, data.tasks[f.id].both[1]].join('\n\n'));
    const crossed = {...first, reportPath:second.reportPath};
    await assert.rejects(dataFor(crossed), /workspace/);
    await assert.rejects(runtime.memory(exe, crossed, decision), /workspace/);
    await assert.rejects(runtime.draft(exe, crossed, items), /workspace/);

    const copies = [];
    const messages = [];
    const host = {workspace: {isTrusted:true}, env: {clipboard: {writeText: s => copies.push(s)}}};
    let rechecked = 0;
    const ws = {value:first, hasUnsaved:()=>false, invalidate:()=>rechecked++, executable:async()=>exe};
    const panel = new ReviewPanel(host, ws, '');
    panel.panel = {active:true, webview:{ postMessage:m=>messages.push(m.response) }};
    panel.data = data;
    const send = payload => panel.handle({reportId:first.id, request:1, ...payload});
    await send({action:'copy', text, items});
    assert.deepEqual(copies, [text]);
    await send({action:'copy', text:'not a generated draft', items});
    await send({action:'copy', text, items:[{id:f.id, choice:'both', tests:true}]});
    await send({action:'copy', text, items, reportId:'expired'});
    await send({action:'queue', text});
    assert.equal(copies.length, 1);
    await send({action:'rescan'});
    assert.equal(rechecked, 1);

    await send(decision);
    assert.equal(messages.at(-1).ok, true);
    assert.equal(rechecked, 2);
    const updated = await runtime.scan(exe, a);
    assert.equal(updated.findings.find(f=>f.preview).decision, 'preview');
    assert(!(await runtime.scan(exe, b)).findings.find(f=>f.preview).decision);
    await assert.rejects(dataFor(first), /changed/);
    const forgot = await runtime.memory(exe, updated, { ...decision, action:'forget', reportId:updated.id });
    assert(forgot.ok);
    const fresh = await runtime.scan(exe, a);
    assert(!fresh.findings.find(f=>f.preview).decision);
    await fs.writeFile(path.join(a, 'access.json'), '{}');
    await assert.rejects(runtime.draft(exe, fresh, items), /draft/);
    const stale = await runtime.memory(exe, fresh, {...decision, reportId:fresh.id});
    assert(!stale.ok, 'a stale disk result cannot persist a user choice');
    console.log('VS Code native engine, two-project isolation, decision, clipboard and stale checks passed');
  } finally {
    await fs.rm(tmp, {recursive:true, force:true});
  }
}

main().catch(e=>{console.error(e); process.exitCode = 1;});
