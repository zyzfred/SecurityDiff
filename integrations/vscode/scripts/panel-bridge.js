'use strict';
// This script runs in the isolated editor panel, never in exported HTML.
(() => {
  const api = acquireVsCodeApi();
  const pending = new Map();
  const data = JSON.parse(document.getElementById('data').textContent);
  let round = 0;
  const focus = id => {
    const index = data.r.findings.findIndex(f => f.id === id);
    if (index >= 0) document.querySelectorAll('#list button')[index]?.click();
  };
  window.addEventListener('message', e => {
    const msg = e.data;
    if (msg?.focus) focus(msg.focus);
    if (msg?.changed === true) window.dispatchEvent(new Event('securitydiff:changed'));
    if (pending.has(msg?.request)) {
      pending.get(msg.request)(msg.response);
      pending.delete(msg.request);
    }
  });
  window.securityDiffBridge = {
    showLatest() {
      // Only the host can select the new report for this workspace.
      api.postMessage({action: 'latest', reportId: data.r.id, request: ++round});
    },
    postMessage(payload) {
      return new Promise(resolve => {
        const request = ++round;
        const timer = setTimeout(() => {
          if (pending.delete(request)) resolve({ok: false, message: '操作超时，请复查。'});
        }, 66000);
        pending.set(request, response => { clearTimeout(timer); resolve(response); });
        api.postMessage({...payload, reportId: data.r.id, request});
      });
    }
  };
  if (data.focus) window.addEventListener('DOMContentLoaded', () => focus(data.focus), {once: true});
})();
