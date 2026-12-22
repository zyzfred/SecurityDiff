// Run with a local Playwright installation. This does not launch a model.
const {chromium}=require('playwright');
const {pathToFileURL}=require('node:url');
const fs=require('node:fs');
const {resolve}=require('node:path');
const assert=require('node:assert/strict');
(async()=>{
 const browser=await chromium.launch({headless:true});
 try{
  for(const [width,colorScheme] of [[1024,'light'],[820,'dark'],[375,'light'],[320,'dark']]){
   const context=await browser.newContext({viewport:{width,height:850},colorScheme,offline:true});
   const page=await context.newPage();const errors=[];
   page.on('pageerror',e=>errors.push(String(e)));
   page.on('console',e=>{if(e.type()==='error')errors.push(e.text())});
   page.on('request',req=>{if(!req.url().startsWith('file:'))errors.push(req.url())});
   await page.addInitScript(()=>Object.defineProperty(navigator,'clipboard',{value:{writeText:async msg=>{window.copied=msg}}}));
   page.setDefaultTimeout(2200);
   await page.goto(pathToFileURL(resolve('prototype/security-diff.html')).href);
   const button=(name)=>page.getByRole('button',{name,exact:true});
   const task=()=>page.locator('#task').textContent();
   assert.equal(await page.locator('.code').count(),4);
   assert.equal(await button('全部加入').isVisible(),false);
   assert.equal(await page.locator('#copy').isVisible(),false);
   await button('复制位置').click();
   assert.equal(await page.evaluate(()=>window.copied),'gallery/access.json:3');
   assert.equal(await page.locator('#composer').isVisible(),false);
   await button('仅预览').click();
   assert.match(await task(),/无法下载原件/);
   await page.getByRole('checkbox').uncheck();
   assert.doesNotMatch(await task(),/回归测试/);
   await button('预览和下载').click();assert.equal(await page.locator('#copy').isVisible(),false);
   await page.getByRole('checkbox').check();assert.match(await task(),/失效链接/);
   await button('本次忽略').click();assert.equal(await page.locator('#copy').isVisible(),false);
   await button('清空选择').click();await button('仅预览').click();
   await button('复制草稿').click();await page.waitForFunction(()=>document.querySelector('#toast').textContent.includes('复制'));
   assert.equal(await page.evaluate(()=>window.copied),await task());
   assert.equal(await page.locator('#queue').isVisible(),false);
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
   if(process.env.SD_SCREENSHOTS){
    fs.mkdirSync(process.env.SD_SCREENSHOTS,{recursive:true});
    await page.locator('#toast').evaluate(n=>n.hidden=true);
    await page.screenshot({path:resolve(process.env.SD_SCREENSHOTS,'preview-'+width+'.png'),fullPage:true});
   }
   assert.deepEqual(errors,[]);await context.close();console.log(width,colorScheme,'ok');
  }
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1})
