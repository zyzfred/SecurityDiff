'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const ui = require('../presentation');

const f = {
  id:'grant', title:'fallback', line:4, severity:'high', preview:true,
  impact:{actor:'持链接的非成员', effect:'持链接的非成员可下载原件', rows:[
    {key:'preview',label:'预览样片',before:'unknown',after:'allow'},
    {key:'download',label:'下载原件',before:'deny',after:'allow'}
  ]}
};

test('wording comes from impact, missing baseline is never rendered as a denial', () => {
  assert.equal(ui.effect(f), f.impact.effect);
  assert.equal(ui.effect({...f,impact:null}), 'fallback');
  assert.equal(ui.transition(f), '预览样片 未知 → 允许   下载原件 不允许 → 允许');
  assert.equal(ui.choices(f)[0].choice, 'preview');
  assert.equal(ui.choices(f)[1].choice, 'both');
  assert.equal(ui.choices({...f,preview:false})[0].choice, 'fix');
});

test('short code has one end note with count, grouped by line and priority', () => {
  const group = ui.group([{...f,line:7}, {...f,preview:false}, f]);
  assert.equal(group.size, 2);
  assert.equal(group.get(4)[0], f);
  const note = ui.linePlan('  "download": ["member","link"]', group.get(4), {diff:true,lens:false});
  assert.match(note.note, /持链接的非成员可下载原件 \+1/);
  assert(!note.lens);
  assert(!note.fallback);
  const link = ui.linePlan('  "download": ["member","link"]', [f], {diff:true, hints:true});
  assert.equal(link.hint, f.impact.effect + ' ›');
  assert(!link.note && !link.lens);
});

test('long lines use CodeLens when available and otherwise rely on status, never overwrite code', () => {
  const long = '\t' + '长行'.repeat(80);
  const a = ui.linePlan(long, [f], {diff:true, lens:true});
  assert(!a.note);
  assert(a.lens.includes(f.impact.effect));
  const b = ui.linePlan(long, [f], {diff:true, lens:false});
  assert(!b.note && !b.lens && b.fallback);
  assert.equal(ui.statusText(3, {active:f}), '$(shield) 3 项安全变化 · 持链接的非成员可下载原件');
});

test('partial coverage and failure are explicit, clean background checks stay quiet', () => {
  assert.equal(ui.statusText(0), '');
  assert.match(ui.statusText(0,{partial:true}), /不完整/);
  assert.match(ui.statusText(0,{failed:true}), /失败/);
  assert.match(ui.statusText(3,{partial:true}), /部分覆盖/);
  assert(!ui.clean('$(warn)\u202e\n').includes('$('));
});
