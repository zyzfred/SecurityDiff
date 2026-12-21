'use strict';

// Optional browser test against the *packaged* panel, with the VS Code message
// transport and clipboard mocked. No external requests and no user account.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright');

async function main() {
  const folder = await fs.realpath(process.argv[2]);
  const runtime = require(path.join(folder, 'runtime.js'));
  const {ReviewPanel} = require(path.join(folder, 'webview.js'));
  const exe = await runtime.binary(folder);
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'sd-panel-'));
  process.env.SECURITY_DIFF_HOME = path.join(tmp, 'private');
  const browser = await chromium.launch({ headless: true });
  try {
    const root = path.join(tmp, 'test project');
    await fs.mkdir(root);
    await fs.writeFile(path.join(root, 'access.json'), JSON.stringify({
      preview: ['member', 'link'], download: ['member', 'link']
    }));
    await fs.writeFile(path.join(root, 'a.ts'), 'export const field = process.env.NEXT_PUBLIC_ADMIN_TOKEN;\n');
    const snapshot = await runtime.scan(exe, root);
    const project = snapshot.findings.find(f => f.preview);
    assert(project && snapshot.findings.length === 2);
    const page = await browser.newPage({viewport: {width: 460, height: 920}, offline:true});
    page.setDefaultTimeout(6000);
    const copies = [];
    const errors = [];
    let checks = 0;
    const ws = {value:snapshot, folder:{name:'test'}, queue:{closed:false},
      hasUnsaved:()=>false, invalidate:()=>checks++, executable:async()=>exe};
    const panel = {active:true, reveal(){ this.active=true; }, onDidDispose(){}, webview:{
      postMessage: msg => page.evaluate(m => window.postMessage(m,'*'), msg),
      onDidReceiveMessage: fn => {panel.handle = fn;}
    }};
    const host = {workspace:{isTrusted:true}, env:{clipboard:{writeText:s=>copies.push(s)}},
      window:{createWebviewPanel:()=>panel}, ViewColumn:{Beside:2}};
    const preview = new ReviewPanel(host, ws, folder);
    await preview.show(snapshot, true, project.id);
    const file = path.join(tmp, 'panel.html');
    await fs.writeFile(file, panel.webview.html);
    page.on('pageerror', e=>errors.push(e.message));
    await page.route(/^https?:/, route=>{ errors.push('network'); return route.abort(); });
    await page.exposeFunction('hostMessage', message => panel.handle(message));
    await page.addInitScript(() => { window.acquireVsCodeApi = () => ({postMessage: m => window.hostMessage(m)}); });
    await page.goto(pathToFileURL(file).href);
    assert.equal(await page.locator('#detail h2').textContent(), project.impact.effect);
    const rights = page.getByRole('table', {name:'不同版本的访问权限'});
    assert.match(await rights.textContent(), /未知/);
    await page.getByRole('button', {name:'模拟下载原件'}).click();
    await page.getByRole('button', {name: '仅预览', exact:true}).click();
    assert.match(await rights.textContent(), /不允许/);
    await page.locator('#copy').click();
    await page.waitForFunction(()=>document.getElementById('toast').textContent.includes('已复制'));
    assert.match(copies.at(-1), /保留分享链接预览/);
    assert(!copies.at(-1).includes('NEXT_PUBLIC_ADMIN_TOKEN'));
    await page.getByRole('button', {name:'全部加入'}).click();
    await page.locator('#copy').click();
    await page.waitForFunction(()=>document.querySelector('#review').getAttribute('aria-busy') === 'false');
    assert.equal(copies.length, 2);
    assert.match(copies.at(-1), /SD.SECRET.002/);
    await page.getByRole('button', {name:'记住本项目的选择'}).click();
    await page.waitForFunction(()=>document.getElementById('toast').textContent.includes('本地约定'));
    assert.equal(checks, 1);
    assert.equal((await runtime.scan(exe, root)).findings.find(f=>f.preview).decision, 'preview');
    await page.locator('#copy').click();
    await page.locator('#liveMessage').waitFor({state:'visible'});
    assert.equal(copies.length, 2, 'stale panel cannot overwrite the clipboard');
    await page.locator('#rescan').click();
    await page.waitForFunction(()=>document.getElementById('toast').textContent.includes('复查'));
    assert.equal(checks, 2);
    // A background scan never replaces a draft without an explicit switch.
    const rechecked = await runtime.scan(exe, root);
    ws.value = rechecked;
    await preview.show(rechecked, true, rechecked.findings.find(f => f.preview).id);
    const before = panel.webview.html;
    await fs.writeFile(file, before);
    await page.reload();
    await page.getByRole('button', {name: '仅预览', exact:true}).click();
    const saved = await page.locator('#task').textContent();
    assert.match(saved, /无法下载原件/);
    await fs.writeFile(path.join(root, 'a.ts'), 'export const name = "demo";\n');
    const fresh = await runtime.scan(exe, root);
    assert.notEqual(fresh.id, rechecked.id);
    ws.value = fresh;
    await preview.show(fresh, false);
    await page.locator('#newVersion').waitFor({state:'visible'});
    assert.equal(panel.webview.html, before);
    assert.equal(await page.locator('#task').textContent(), saved);
    assert.equal(await page.locator('#copy').isDisabled(), true);
    assert.equal(copies.length, 2);
    await page.locator('#latest').click();
    await require('node:timers/promises').setImmediate();
    for (let i=0; i<50 && preview.data.r.id !== fresh.id; ++i) {
      await require('node:timers/promises').setTimeout(20);
    }
    assert.equal(preview.data.r.id, fresh.id);
    assert.notEqual(panel.webview.html, before);
    await fs.writeFile(file, panel.webview.html);
    await page.reload();
    assert.equal(await page.locator('#newVersion').isVisible(),false);
    assert.equal(await page.locator('#composer').isVisible(),false);
    assert.equal(await page.locator('#list button').count(), 1);
    assert.equal(copies.length, 2);
    assert.equal(await page.locator('#queue').isVisible(), false);
    assert.deepEqual(errors, []);
    assert(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
    console.log('VSIX panel preview, copy, batch, memory, re-scan and CSP smoke checks passed');
  } finally {
    await browser.close();
    await fs.rm(tmp, {recursive:true, force:true});
  }
}
main().catch(e=>{console.error(e);process.exitCode = 1;});
