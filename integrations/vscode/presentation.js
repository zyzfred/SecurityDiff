'use strict';

// Keep the impact visible outside the detailed report. Never infer permission
// changes from missing data or interpolate raw code into a clickable label.
const clean = s => typeof s === 'string' ? s.replace(/[\p{Cc}\p{Cf}]/gu, ' ').replaceAll('$(', '＄(').trim() : '';
const effect = f => clean(f.impact?.effect) || clean(f.title);
const rank = {high: 0, medium: 1, low: 2};

function transition(f) {
  const states = {allow:'允许', deny:'不允许'};
  const rows = f.impact?.rows ?? [];
  return rows.filter(r => ['preview','download'].includes(r.key)).map(r =>
    clean(r.label) + ' ' + (states[r.before] || '未知') + ' → ' + (states[r.after] || '未知')).join('   ');
}

function priority(a, b) {
  return rank[a.severity] - rank[b.severity] || Number(!!b.preview) - Number(!!a.preview) || a.line - b.line;
}

function group(lines) {
  const byLine = new Map();
  for (const f of [...lines].sort(priority)) {
    if (!byLine.has(f.line)) byLine.set(f.line, []);
    byLine.get(f.line).push(f);
  }
  return byLine;
}

// A VS Code editor does not expose its viewport width in pixels. Use a
// conservative character budget in split views, never overlay or rewrite text.
function cells(s, tab = 4) {
  let n = 0;
  for (const c of s) {
    n += c === '\t' ? tab - (n % tab) : c.codePointAt(0) >= 0x1100 ? 2 : 1;
    if (n > 160) break;
  }
  return n;
}

function compact(s, width) {
  if (cells(s) <= width) return s;
  let value = '';
  for (const c of s) {
    if (cells(value + c) >= width) break;
    value += c;
  }
  return value.trimEnd() + '…';
}

function linePlan(text, hits, {diff = false, lens = true, hints = false, tab = 4} = {}) {
  const lead = hits[0];
  const rest = hits.length > 1 ? ' +' + (hits.length - 1) : '';
  const impact = compact(effect(lead), diff ? 36 : 54) + rest;
  const runsLong = cells(text, tab) + cells(impact) + 5 > (diff ? 68 : 104);
  const choose = hits.length > 1 ? '选择问题' : lead.preview ? '选择分享范围' : '处理';
  // On long lines CodeLens moves the summary above the code. Hosts that hide
  // CodeLens retain a clickable, contextual summary in the status bar.
  return {
    note: runsLong || hints ? '' : '· ' + impact,
    hint: runsLong || !hints ? '' : impact + ' ›',
    lens: lens && (runsLong || (lead.preview && !hints)) ?
      '$(shield) ' + (runsLong ? impact + '  ·  ' : '') + choose : '',
    fallback: runsLong && !lens
  };
}

function choices(f) {
  const open = {label:'$(open-preview) 打开完整报告', description:'查看依据、记住选择或批量处理', choice:'report'};
  if (f.preview) return [
    {label:'仅预览', description:'复制修复草稿', detail:'保留分享预览，仅成员可下载原件。附回归测试要求。', choice:'preview'},
    {label:'预览和下载', description:'复制验收草稿', detail:'保留现有授权，验证有效和失效链接的权限。', choice:'both'},
    open
  ];
  return [
    {label:'$(copy) 复制修复草稿', description:'包含验收要求', detail:clean(f.fix), choice:'fix'},
    open
  ];
}

function statusText(count, {partial = false, failed = false, busy = false, active, diff = false} = {}) {
  if (!count) {
    if (failed) return '$(warning) 安全检查失败';
    if (partial) return '$(shield) 检查不完整';
    if (busy) return '$(sync~spin) 安全检查';
    return diff ? '$(shield) 安全检查' : '';
  }
  const current = active ? ' · ' + compact(effect(active), 34) : '';
  const suffix = failed || partial ? ' · 部分覆盖' : '';
  return '$(shield) ' + count + ' 项安全变化' + current + suffix;
}

module.exports = {clean, effect, group, linePlan, priority, transition, choices, statusText};
