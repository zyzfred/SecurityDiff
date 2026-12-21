// Optional documentation capture. Runs only the synthetic, offline demo.
'use strict';
const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const {resolve} = require('node:path');
const {pathToFileURL} = require('node:url');
const root = resolve(__dirname, '..');

async function capture() {
  const browser = await chromium.launch({headless: true});
  try {
    const page = await browser.newPage({
      viewport: {width: 920, height: 728},
      deviceScaleFactor: 2,
      colorScheme: 'light', offline: true, locale: 'zh-CN'
    });
    page.setDefaultTimeout(4000);
    const url = pathToFileURL(resolve(root, 'prototype/security-diff.html')).href;
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    page.on('request', request => { if (request.url() !== url) errors.push('unexpected request'); });
    await page.goto(url);
    const example = await page.locator('#data').evaluate(el => JSON.parse(el.textContent));
    assert.equal(example.r.scope, 'demo');
    assert.equal(example.r.findings.length, 1);
    assert.equal(example.r.findings[0].path, 'gallery/access.json');
    assert.equal(example.r.findings[0].line, 3);
    await page.getByRole('button', {name:'模拟下载原件',exact:true}).click();
    await page.getByRole('button', {name:'仅预览',exact:true}).click();
    await page.mouse.move(5,5);
    assert.equal(await page.locator('#queue').isVisible(),false);
    assert.match(await page.locator('.trial').innerText(), /拒绝/);
    assert.deepEqual(errors, []);
    const png = await page.screenshot({fullPage:true});
    const checkedIn = resolve(root, 'docs/assets/preview.png');
    if (process.argv[2] === '--check') {
      assert(png.equals(await fs.readFile(checkedIn)),
        'Preview differs. Inspect the rendered result, browser build and installed fonts.');
    } else {
      await fs.writeFile(resolve(process.argv[2] || checkedIn), png);
    }
  } finally {
    await browser.close();
  }
}
capture().catch(e => { console.error(e); process.exitCode = 1; });
