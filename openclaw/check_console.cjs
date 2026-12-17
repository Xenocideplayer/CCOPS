const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const url=require('node:url'),path=require('node:path');
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.BROWSER_PATH,
   args:['--disable-background-networking','--disable-sync','--no-first-run','--disable-component-update','--disable-brave-update','--disable-gpu']});
 try{
 const p=await browser.newPage({offline:true});
 p.setDefaultTimeout(4000);
 const errors=[];
 p.on('pageerror',e=>errors.push(e.message));
 p.on('request',r=>{if(!r.url().startsWith('file:'))errors.push('External request')});
 await p.goto(url.pathToFileURL(path.resolve(__dirname,'console.html')).href);
 const type=async text=>{await p.fill('#prompt',text);await p.press('#prompt','Enter')};
 const click=id=>p.click('#'+id);
 const tail=()=>p.textContent('.message:last-child');
 const capture=async name=>{
  await p.evaluate(()=>{document.activeElement.blur();window.scrollTo(0,0)});
  if(process.env.CAPTURE)await p.screenshot({path:path.join(process.env.CAPTURE,name+'.png'),fullPage:true});
 };
 const fits=async()=>assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth && [...document.querySelectorAll('.row,.condition,.actions,.tabbar')].every(e=>e.scrollWidth<=e.clientWidth+1)),true);
 for(const [width,height] of [[1440,940],[1280,800],[960,720],[390,844],[320,640]]){
  await p.setViewportSize({width,height});await click('reset');
  assert.deepEqual(errors,[]);
  assert.equal(await p.locator('#rows .row').count(),8);
  await capture('fleet-'+width);
  await fits();
  const arrow=await p.locator('.insight svg').boundingBox();
  assert(arrow.width<24 && arrow.height<24);
  assert(await p.locator('.insight').evaluate(b=>b.offsetHeight<55 && b.scrollWidth<=b.clientWidth+1));
  if(width<940)await click('jump');
  await p.click('.insight');assert.match(await tail(),/1 expired key/);
  await type('update nodes 1-8');
  assert.match(await tail(),/Review only · 1, 2, 3, 5, 6, 8.*Read-only · 4.*Critical · 7/s);
  await click('missing');
  assert.match(await p.textContent('#thread'),/Previous preview expired/);
  await type('update nodes 1-8');
  assert.match(await tail(),/Site hold · Uplink unknown.*Unknown · 4, 7/s);
  await click('attention');
  assert.equal(await p.locator('#rows .row:visible').count(),2);
  assert.equal(await p.isDisabled('#preview'),true);
  await type('update selected');assert.match(await tail(),/valid range/);
  await click('clear');await click('selectAll');await click('preview');
  assert.match(await tail(),/Unknown · 4, 7/);
  await click('missing');await click('all');
  assert.equal(await p.locator('#rows input:checked').count(),2);
  await click('disk');await click('wan');await click('ups');
  await type('update nodes 1-8');
  assert.match(await tail(),/Degraded · 1.*Site hold · 2, 3, 5, 6, 8/s);
  await fits();
  await capture('holds-'+width);
  await type('show offline nodes');assert.match(await tail(),/1 offline peer/);
  await type('show pending updates');assert.match(await tail(),/25 reported/);
  await type('why is node 7 critical?');assert.match(await tail(),/expired key/);
  await type('check node 4');assert.match(await tail(),/3,200 rpm/);
  await type('show storage');assert.match(await tail(),/failed disk/);
  await type('show power');assert.match(await tail(),/18 min/);
  await click('tab-review');await click('approve');
  assert.match(await p.textContent('#outcome'),/Approval unavailable/);
  await click('scope');await click('deny');
  assert.match(await p.textContent('#verdict'),/Out of scope/);
  await click('tab-log');assert.match(await p.textContent('#log'),/Preview expired/);
  await click('reset');
  await type('update nodes 1,3-5');assert.equal(await p.locator('#rows input:checked').count(),4);
  await type('cancel');assert.equal(await p.locator('#rows input:checked').count(),0);
  await type('update nodes 2-9');assert.match(await tail(),/valid range/);
  await type('<img src=bad>');assert.equal(await p.locator('img').count(),0);
  await click('reset');assert.equal(await p.locator('#rows input:checked').count(),0);
  await click('attention');await click('selectAll');await click('preview');
  assert.match(await tail(),/Critical · 7/);
  await click('reset');
  assert.deepEqual(errors,[]);console.log('PASS',width);
 }
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1})
