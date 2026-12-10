const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright');

const posArgs = process.argv.slice(2).filter(a => !a.startsWith('--'));
const [base, output, siteDir] = posArgs;
const results = [];
const joinRoute = route => new URL(route.replace(/^\//, ''), base.endsWith('/') ? base : base + '/').href;
const home = lang => '?lang=' + lang;
const workspace = lang => 'current/workspace/' + lang + '/index.html?view=workspace';
const native = 'current/browser/zh-CN/index.html?view=native';
const compare = lang => 'current/investigation/' + lang + '/index.html?run=run-3bfc6838a9c6&compare_a=run-860466af8a9a&compare_b=run-3bfc6838a9c6&compare_dim=files';
const wait = selector => page => page.locator(selector).waitFor({state:'visible'});

(async () => {
  const browser = await chromium.launch({...(process.env.PLAYWRIGHT_CHANNEL ? {channel: process.env.PLAYWRIGHT_CHANNEL} : {}), headless:true});
  async function test(name, check, width=1440) {
    const ctx = await browser.newContext({viewport:{width,height:width < 600 ? 844 : 900}, reducedMotion:'reduce'});
    const p = await ctx.newPage();
    p.setDefaultTimeout(4000);
    const errors=[];
    p.on('pageerror', e => errors.push(e.message));
    try {
      const detail=await check(p,route=>p.goto(joinRoute(route)));
      assert.deepEqual(errors,[]);
      results.push({name,pass:true,detail});
    } catch(e) { results.push({name,pass:false,detail:e.message.split('\n').slice(0,6).join(' ')}); }
    finally { await ctx.close(); }
    console.log(JSON.stringify(results.at(-1)));
  }
  try {
    await test('wide evidence graphs fit on entry and preserve manual zoom',async(p,go)=>{
      for(const [run,lens] of [['run-double-attempt','orchestration'],['a2a-demo','substrate']]){
        await go('zh-CN/replay.html?'+new URLSearchParams({run,lens,live:'0'}));
        const svg=p.locator('#dag svg'), frame=svg.locator('[data-id] .frame').first();
        await frame.waitFor();
        const width=()=>svg.evaluate(el=>el.width.baseVal.value);
        const fitted=await width(), panel=await p.locator('#dag').evaluate(el=>el.clientWidth);
        assert.ok(fitted<=panel && fitted>panel-20);
        await p.locator('#wb-zin').click();
        const manual=await width();
        assert.ok(manual>fitted);
        const id=await p.evaluate(()=>window._lensManifest.nodes.find(n=>!n.data?.drilldown_lens).id);
        const node=svg.locator('[data-id='+JSON.stringify(id)+']');
        await node.click();
        assert.equal(await node.getAttribute('aria-pressed'),'true');
        assert.equal(await width(),manual);
        await p.setViewportSize({width:1366,height:900});
        assert.equal(await width(),manual);
        await p.locator('#wb-zfit').click();
        assert.ok(await width()<=await p.locator('#dag').evaluate(el=>el.clientWidth));
        await p.setViewportSize({width:1440,height:900});
        await p.waitForFunction(w=>document.querySelector('#dag svg')?.width.baseVal.value===w,fitted);
      }
    });
    await test('graph selection, keyboard focus and risk keep distinct outlines',async(p,go)=>{
      const paint=node=>node.evaluate(el=>{
        const halo=getComputedStyle(el.querySelector('.halo'));
        return {outline:getComputedStyle(el).outlineStyle, visible:halo.display!=='none',
          opacity:Number(halo.strokeOpacity), dash:halo.strokeDasharray, ring:halo.stroke,
          frame:getComputedStyle(el.querySelector('.frame')).stroke, focused:el.matches(':focus-visible')};
      });
      await go('zh-CN/replay.html?run=run-double-attempt&lens=orchestration&live=0');
      const alice=p.locator('#dag [data-id]').filter({has:p.getByText('alice',{exact:true})}).first();
      await alice.click();
      const selected=await paint(alice);
      assert.equal(await alice.getAttribute('aria-pressed'),'true');
      assert.equal(selected.outline,'none','The native square outline covers the rounded SVG node');
      assert.ok(selected.visible && selected.opacity>0 && selected.opacity<1);
      assert.ok(await alice.evaluate(node=>{
        const b=node.querySelector('.halo').getBoundingClientRect();
        return document.elementFromPoint(b.left+b.width/2,b.top)?.closest('[data-id]')===node;
      }));
      await alice.press('ArrowRight');
      const focused=p.locator('#dag [data-id]:focus');
      const keyboard=await paint(focused);
      assert.ok(keyboard.focused && keyboard.visible && keyboard.opacity>selected.opacity);
      assert.equal(await focused.getAttribute('aria-pressed'),'false');
      const find=p.locator('#wb-find');
      await find.fill('bob');
      const match=p.locator('#dag .graph-match').first();
      assert.notEqual((await paint(match)).dash,'none');
      await find.press('Enter');
      assert.ok((await paint(focused)).focused);
      await p.emulateMedia({forcedColors:'active'});
      const contrast=await paint(focused);
      assert.ok(contrast.visible && contrast.opacity===1 && contrast.ring!=='none');
      await p.emulateMedia({forcedColors:'none'});
      await go('zh-CN/replay.html?run=run-double-attempt&lens=security&detail=raw&live=0');
      await p.locator('#dag [data-id]').first().waitFor();
      await p.locator('[data-ov=risk]').click();
      const risk=p.locator('#dag .risky[data-id^="policy_decision/"]').first();
      const original=await paint(risk);
      await risk.click();
      const active=await paint(risk);
      assert.equal(await risk.getAttribute('aria-pressed'),'true');
      assert.equal(active.frame,original.frame);
      assert.ok(active.visible && active.frame!==active.ring);
      await risk.press('Enter');
      const focusedRisk=await paint(risk);
      assert.ok(focusedRisk.focused && focusedRisk.frame===original.frame && focusedRisk.ring!==original.frame);
    });
    await test('workspace card agrees with owned receipt',async(p,go)=>{
      await go(home('zh-CN'));
      const cards=JSON.parse(await p.locator('#featured-card-data').textContent());
      const wsHref=new URL(await p.locator('#recCardWs').getAttribute('href'),p.url());
      assert.equal(wsHref.searchParams.get('run'),cards.workspace.run);
      await go(workspace('zh-CN'));
      await p.getByRole('button',{name:/workspace_bash rev 3.*result.txt/}).click();
      const raw=JSON.parse(await p.locator('#ws-detail pre').innerText()), r=raw.view.last_receipt;
      assert.equal(r.ref,raw.operation_ref); assert.equal(r.tool_call_id,raw.tool_call_id);
      const change=r.changes.find(x=>x.path==='result.txt');
      assert.ok(change && change.after.SizeBytes===25 && change.after.Hash);
      return {tool:await p.locator('#ws-detail h3').first().innerText(),id:r.tool_call_id,revision:[r.input_revision,r.output_revision]};
    });
    await test('saved count and per-attachment verification',async(p,go)=>{
      await go(native);
      await wait('#nat-inline-att img')(p);
      assert.equal(await p.locator('#nat-att-pill').innerText(),'已保存 2 份附件');
      await p.getByRole('button',{name:/^har .*HAR/i}).click();
      await p.getByText(/网络档案（SHA-256 已校验）/).waitFor();
      return 'PNG and HAR verified separately';
    });
    // Only intercept the browser's copy of the replay API. Original recordings stay untouched.
    async function override(p, body, before = '') {
      await p.route('**/assets/replay.js', async route=>{
        const source=await route.fetch();
        const wrapper='\n;{const original=window.AgentProvReplay;window.AgentProvReplay={...original, async query(path,opts){'+before+';const value=await original.query(path,opts);'+body+';return value;}}}';
        await route.fulfill({response:source,body:(await source.text())+wrapper});
      });
    }
    await test('related sessions retain the recorded evidence and destination scope',async(p,go)=>{
      await go('current/investigation/en/index.html?run=run-860466af8a9a&view=session');
      await p.locator('#wb-related').click();
      const row=p.locator('[data-related-list] article').first();
      await row.waitFor();
      await row.locator('summary').click();
      const proof=JSON.parse(await row.locator('pre').innerText());
      assert.ok(proof.evidence.some(e=>e.object_hash && e.source_id));
      const href=new URL(await row.locator('a').first().getAttribute('href'));
      assert.ok(href.searchParams.get('harness') && href.searchParams.get('session'));
      await p.goto(href.href);
      await p.locator('#dag svg').waitFor();
      return {run:href.searchParams.get('run'),evidence:proof.evidence.length};
    });
    await test('session reader pages real saved text in both directions',async(p,go)=>{
      await override(p,'',`if(path.startsWith('/api/context/content?')){const u=new URL(path,location.href);u.searchParams.set('limit','16');path=u.pathname+u.search;}`);
      await go('current/investigation/en/index.html?run=run-860466af8a9a&view=session');
      await p.locator('#session-list [data-read-entry]').first().click();
      const reader=p.locator('[data-session-reader]'), first=reader.locator('pre').first();
      const text=await first.innerText();
      await reader.locator('[data-page=next]').click();
      await reader.locator('[data-page=prev]').waitFor();
      assert.notEqual(await first.innerText(),text);
      await reader.locator('[data-page=prev]').click();
      await reader.locator('[data-page=next]').waitFor();
      assert.equal(await first.innerText(),text);
    });
    await test('unverified and failed states never claim success',async(p,go)=>{
      await override(p,"if(path.startsWith('/api/overview?'))delete value.verify; if(path.startsWith('/api/context/attachment?')&&value.data)value.data=(value.data[0]==='A'?'B':'A')+value.data.slice(1)");
      await go(native);
      await wait('#nat-inline-att .wb-alert')(p);
      assert.match(await p.locator('#nat-inline-att').innerText(),/mismatch|失败|不匹配/i);
      assert.equal(await p.locator('#nat-inline-att img').count(),0);
      await p.locator('#wb-verify').click();
      assert.match(await p.locator('#wb-info-body dd').nth(1).innerText(),/未校验/);
      assert.match(await p.locator('#wb-verify').innerText(),/未校验/);
      assert.equal(await p.locator('#nat-att-pill').innerText(),'已保存 2 份附件');
    });
    for (const [width,lang] of [[1440,'zh-CN'],[390,'zh-CN'],[320,'en']]) {
      await test('receipt fits '+width+' '+lang,async(p,go)=>{
        await go(workspace(lang));
        await p.getByRole('button',{name:/workspace_bash rev 3.*result.txt/}).click();
        const sizes=await p.evaluate(()=>{
          const table=document.querySelector('#ws-detail table'),box=table.parentElement, r=box.getBoundingClientRect();
          return {viewport:innerWidth,doc:document.documentElement.scrollWidth,boxRight:r.right,boxLeft:r.left,
            tableScrollable:box.scrollWidth>box.clientWidth,overflow:getComputedStyle(box).overflowX};
        });
        assert.ok(sizes.doc<=width+1 && sizes.boxLeft>=-1 && sizes.boxRight<=width+1,JSON.stringify(sizes));
        if(sizes.tableScrollable)assert.match(sizes.overflow,/auto|scroll/);
        if(width===390){await p.locator('#ws-detail .wb-table').scrollIntoViewIfNeeded();await p.screenshot({path:path.join(path.dirname(output),'receipt-mobile.png')});}
        return sizes;
      },width);
      await test('library tour and docs '+width+' '+lang,async(p,go)=>{
        await go(home(lang));
        await wait('#page-tour-invite')(p);
        assert.equal(await p.locator('.agentprov-tour').count(),0);
        await p.locator('#page-tour-start').click();
        let docs=false; let count=0;
        while(await p.locator('.agentprov-tour').count() && count++<24){
          const target=p.locator('.driver-active-element');
          docs ||= /guides\/(quickstart|start)\.html/.test(await target.getAttribute('href')||'');
          await p.locator('.driver-popover-next-btn').click();
        }
        assert.ok(count>=5 && count<24 && docs,'tour must include visible docs, steps='+count);
        await p.reload();await wait('#page-tour-start')(p);
        await p.locator('#page-tour-start').click();await p.locator('.tour-skip').click();
        await p.goto(joinRoute(workspace(lang)));await wait('#ws-detail pre')(p);
        assert.equal(await p.locator('#page-tour-invite').count(),0);
        return {steps:count,docs:true};
      },width);
    }
    await test('comparison first, reader tour after close',async(p,go)=>{
      await go(compare('zh-CN'));
      await p.locator('#wb-compare-dlg[open]').getByRole('button',{name:/文件证据/}).waitFor();
      assert.equal(await p.locator('#page-tour-invite,.agentprov-tour').count(),0);
      await p.locator('[data-close="wb-compare-dlg"]').click();
      await wait('#page-tour-invite')(p);
      const url=p.url(), tab=await p.locator('.wb-tab[aria-selected=true]').getAttribute('data-mode');
      await p.locator('#page-tour-start').click();
      await p.locator('.driver-popover-next-btn').click();
      await p.locator('.driver-popover-prev-btn').click();
      await p.locator('.tour-skip').click();
      assert.equal(await p.locator('.wb-tab[aria-selected=true]').getAttribute('data-mode'),tab);
      assert.equal(p.url(),url);
    });
    if (process.argv.includes('--extended')) {
      await test('home responsive layout and AP brand across all widths',async(p,go)=>{
        const readings=[];
        for(const lang of ['zh-CN','en']){
          await go(home(lang));
          for(const w of [320,390,600,601,780,800,980,981,1024,1440]){
            await p.setViewportSize({width:w,height:844});
            const m=await p.evaluate(()=>{
              const root=document.documentElement;
              const mark=document.querySelector('.brand-svg-nav');
              const words=document.querySelector('.brand-words');
              return {
                width:innerWidth, client:root.clientWidth, doc:root.scrollWidth,
                markOk:Boolean(mark && mark.getBoundingClientRect().width>0),
                wordsHidden:words ? getComputedStyle(words).display==='none' : false,
                sections:['tour','results','ledgerCard','recordings'].every(id=>Boolean(document.getElementById(id)))
              };
            });
            assert.equal(m.width,w);
            assert.ok(m.doc<=m.client,JSON.stringify(m));
            assert.ok(m.markOk && m.sections,JSON.stringify(m));
            if(w<=400) assert.ok(m.wordsHidden,'expected compact brand at '+w);
            readings.push([lang,w,m.doc]);
            if(w===390 && lang==='zh-CN'){
              await p.locator('#results').screenshot({path:path.join(path.dirname(output),'home-card-390.png')});
              await p.locator('#recordings').screenshot({path:path.join(path.dirname(output),'browser-card-390.png')});
            }
          }
        }
        return readings;
      });
      await test('compact reader header and rounded opt-in guide',async(p,go)=>{
        await go(workspace('zh-CN')+'&tour=1');
        await wait('#page-tour-invite')(p);
        for(const w of [320,390,980,981,1440]){
          await p.setViewportSize({width:w,height:844});
          assert.equal(await p.locator('.wb-div').first().isVisible(),w>980);
        }
        await p.setViewportSize({width:390,height:844});
        const radius=sel=>p.locator(sel).evaluate(el=>parseFloat(getComputedStyle(el).borderTopLeftRadius));
        assert.ok(await radius('#page-tour-start')>=100);
        assert.equal(await radius('#page-tour-invite'),14);
        await p.locator('#page-tour-start').click();
        assert.equal(await radius('.agentprov-tour'),14);
        assert.ok(await radius('.driver-popover-next-btn')>=100);
        await p.screenshot({path:path.join(path.dirname(output),'reader-tour-390.png')});
        await p.locator('.driver-popover-next-btn').click();
        await p.locator('.tour-skip').click();
      },390);
      await test('featured recordings, brand page, and media assets agree with linked runs',async(p,go)=>{
        for(const lang of ['zh-CN','en']){
          await go(home(lang));
          const cards=JSON.parse(await p.locator('#featured-card-data').textContent());
          const invUrl=new URL(await p.locator('#recCardInv').getAttribute('href'),p.url());
          assert.equal(invUrl.searchParams.get('compare_a'),cards.investigation.before.run);
          assert.equal(invUrl.searchParams.get('compare_b'),cards.investigation.after.run);
          assert.equal(new URL(await p.locator('#recCardWs').getAttribute('href'),p.url()).searchParams.get('run'),cards.workspace.run);
          assert.equal(new URL(await p.locator('#recCardBr').getAttribute('href'),p.url()).searchParams.get('run'),cards.browser.run);
          for(const sel of ['#recImg1','#recImg2','#recImg3','#recImg4']){
            const src=await p.locator(sel).getAttribute('src');
            const res=await p.request.get(new URL(src,p.url()).href);
            assert.ok(res.ok(),sel+' failed: '+src);
          }
          for(const asset of ['brand/favicon.svg','brand/favicon-32.png','brand/apple-touch-icon-180.png','brand/ap-mark-white.svg','brand/index.html']){
            const res=await p.request.get(new URL(asset,p.url()).href);
            assert.ok(res.ok(),'brand asset failed: '+asset);
          }
        }
        await go('brand/index.html');
        assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth && Array.from(document.querySelectorAll('img')).every(i=>i.complete && i.naturalWidth>0)));
      });
      await test('explicit graph statuses and absent counts',async(p,go)=>{
        await override(p,"if(path.startsWith('/api/overview?'))value.verify={status:new URL(location.href).searchParams.get('test_status')}");
        for(const [status,text,tone] of [['ok','图完整性通过','ok'],['subset','选定证据副本','warn'],['failed','图完整性校验失败','bad'],['deferred','图校验已延后','neutral'],['unavailable','图校验结果不可用','neutral'],['new_status','图完整性未校验','neutral']]){
          await go(native+'&test_status='+status);
          await wait('#nat-inline-att img')(p);
          assert.ok((await p.locator('#wb-verify').innerText()).includes(text));
          assert.ok(await p.locator('#wb-verify').evaluate((e,c)=>e.classList.contains(c),tone));
          await p.locator('#wb-verify').click();
          assert.equal(await p.locator('#wb-info-body dd').nth(1).innerText(),text);
        }
      });
      await test('reader walkthrough on phone preserves receipt and scope',async(p,go)=>{
        await go(workspace('zh-CN'));
        await p.getByRole('button',{name:/workspace_bash rev 3.*result.txt/}).click();
        const url=p.url(); await p.locator('#page-tour-start').click();
        let count=0, workspaceSteps=0;
        while(await p.locator('.agentprov-tour').count() && count++<26) {
          const active=p.locator('.driver-active-element'), pop=p.locator('.agentprov-tour');
          if(await active.evaluate(e=>!!e.closest('[data-view=workspace]'))) workspaceSteps++;
          await p.waitForFunction(()=>{
            const r=document.querySelector('.agentprov-tour')?.getBoundingClientRect();
            return r && r.left>=-1 && r.right<=innerWidth+1 && r.top>=-1 && r.bottom<=innerHeight+1;
          },null,{timeout:2200});
          await pop.locator('.driver-popover-next-btn').click();
        }
        assert.ok(workspaceSteps>=2 && count<26);
        assert.equal(p.url(),url);
        assert.match(await p.locator('#ws-list .on').innerText(),/workspace_bash/);
        return {steps:count,workspaceSteps};
      },320);
      await test('file reader offline and without local storage',async p=>{
        await p.addInitScript(()=>{Object.defineProperty(window,'localStorage',{get(){throw new Error('unavailable')}});});
        const remote=[];
        p.on('request',req=>{if(/^https?:/.test(req.url()))remote.push(req.url());});
        await p.context().setOffline(true);
        const rootDir = siteDir ? path.resolve(siteDir) : path.resolve(__dirname, '../../output/site');
        const file=require('node:url').pathToFileURL(path.join(rootDir, 'current/browser/en/index.html'));
        file.search='?view=native';
        await p.goto(file.href);
        await wait('#nat-inline-att img')(p);
        assert.match(await p.locator('#nat-att-pill').innerText(),/^Saved attachments: 2$/);
        await wait('#page-tour-invite')(p);
        await p.locator('#page-tour-start').click();
        await p.locator('.driver-popover-next-btn').click();
        await p.keyboard.press('Escape');
        await p.locator('.agentprov-tour').waitFor({state:'detached'});
        assert.deepEqual(remote,[]);
      });
    }
  } finally {await browser.close(); fs.writeFileSync(output,JSON.stringify(results,null,2)+'\n');}
  if(results.some(r=>!r.pass)) process.exitCode=1;
})().catch(e=>{console.error(e);process.exitCode=1});
