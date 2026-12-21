'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const {allowedDraft, extract, render} = require('../webview');
const {memory} = require('../runtime');

const snapshot = {id: 'a1', created: 'today', findings: [
  {id: 'one', preview: true}, {id: 'two'}
]};
const data = {r: snapshot, header: 'Review:', tasks: {
  one: {preview: ['keep', 'keep+test'], both: ['', 'authorize+test'], fix: ['generic']},
  two: {fix: ['fix', 'fix+test']}
}};
const inCache = '<script src="unknown"></script><script type="application/json" id="data">' +
  JSON.stringify(data) + '</script>';

test('imports only inert JSON for the expected report snapshot', () => {
  assert.deepEqual(extract(inCache, snapshot), data);
  for (const e of [{id: 'old'}, {created: 'yesterday'}, {findings: []}]) {
    assert.throws(() => extract(inCache, {...snapshot, ...e}));
  }
  assert.throws(() => extract('<html>missing</html>', snapshot));
  assert.throws(() => extract(inCache.replace('{"r":','{"archived":true,"r":'), snapshot));
});

test('only installed markup can create an HTML tag, including data with $ sequences', () => {
  const item = {...data, project: '</script><img src="test">$&'};
  const out = render('[header]@DATA@[tail]', item, 'one');
  assert(!out.includes('<'));
  assert(!out.includes('@DATA@'));
  const parsed = JSON.parse(out.slice(8,-6));
  assert.equal(parsed.project, item.project);
  assert.equal(parsed.focus, 'one');
});

test('clipboard requires the engine header, verified drafts, and a choice for every access issue', () => {
  assert(allowedDraft(data, 'Review:\n\nkeep\n\nfix+test'));
  assert(allowedDraft(data, 'Review:\n\nauthorize+test'));
  for (const s of ['fix', 'Review:', 'Review:\n\ngeneric', 'Review:\n\nkeep\n\nkeep',
    'Review:\n\nother', 'Review:\n\nkeep\n\nauthorize+test', 'Review:\n\n',
    'a'.repeat(32001)]) assert(!allowedDraft(data, s));
});

test('webview cannot submit prompts, select a different report, or write a non-preview choice', async () => {
  const valid = {reportId: snapshot.id, action: 'memory', items: [{id:'one', choice:'preview'}]};
  for (const bad of [{action:'queue'}, {reportId:'other'}, {items:[]},
    {items:[{id:'two',choice:'preview'}]}, {items:[{id:'one',choice:'invalid'}]}]) {
    await assert.rejects(memory('/missing', snapshot, {...valid, ...bad}), /decision/);
  }
});
