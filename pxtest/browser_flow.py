import asyncio, json, re
from playwright.async_api import async_playwright

async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(headless=False, args=['--disable-blink-features=AutomationControlled'])
        ctx = await b.new_context(viewport={'width':1280,'height':800})
        pg = await ctx.new_page()
        pg.on('requestfailed', lambda r: print('REQFAIL', r.url[:80], r.failure))
        pg.on('console', lambda m: print('CON', m.text[:500]))
        pg.on('response', lambda r: print('RESP', r.status, r.url[:90]) if 'risk' in r.url else None)
        await pg.goto('https://signup.live.com?lic=1', wait_until='domcontentloaded')
        await pg.wait_for_timeout(3000)
        print('URL', pg.url)
        html = await pg.content()
        m = re.search(r'"apiCanary":"([^"]+)"', html)
        canary = m.group(1).replace('\\u002b','+').replace('\\u002f','/') if m else ''
        hpgid = re.search(r'"hpgid":(\d+)', html).group(1)
        print('canary', bool(canary), 'hpgid', hpgid)
        # initialize from page context
        init = await pg.evaluate("""async ({canary,hpgid}) => {
          const cid = crypto.randomUUID();
          const r = await fetch('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/initialize', {
            method:'POST', credentials:'omit',
            headers:{'Content-Type':'application/json; charset=utf-8','Accept':'application/json',
              'canary':canary,'hpgid':hpgid,'hpgact':'0','client-request-id':cid,'correlationId':cid.replace(/-/g,''),
              'Origin':'https://signup.live.com'},
            body: JSON.stringify({continuationToken:''})});
          return await r.json();
        }""", {'canary':canary,'hpgid':hpgid})
        print('init', init.get('state'), str(init.get('riskInitializationData'))[:200])
        url = init['riskInitializationData'][0]['humanSensorUrl']
        # open iframe page in same context to run PX sensor
        pg2 = await ctx.new_page()
        await pg2.goto(url)
        await pg2.wait_for_timeout(8000)
        ck = {c['name']:c['value'] for c in await ctx.cookies('https://iframe.hsprotect.net')}
        print('ck', list(ck))
        # do CheckAvailable from page context to get fresh canary
        chk = await pg.evaluate("""async ({email,uaid,hpgid}) => {
          const r = await fetch('https://signup.live.com/API/CheckAvailableSigninNames?lic=1', {method:'POST',
            headers:{'Content-Type':'application/json; charset=utf-8','Accept':'application/json','hpgid':hpgid,'hpgact':'0'},
            body: JSON.stringify({includeSuggestions:true,signInName:email,uiflvr:1001,scid:100118,uaid:uaid,hpgid:parseInt(hpgid)})});
          return await r.json();
        }""", {'email':'zxcvbnmasdfgh123@hotmail.com','uaid':init.get('sessionId',''),'hpgid':hpgid})
        print('checkavail', chk.get('isAvailable'))
        c2 = chk.get('apiCanary', canary)
        ver = await pg.evaluate("""async ({tok,px3,pxde,pxvid,canary,hpgid,email}) => {
          const r = await fetch('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/verify', {
            method:'POST', credentials:'omit',
            headers:{'Content-Type':'application/json; charset=utf-8','Accept':'application/json',
              'canary':canary,'hpgid':hpgid,'hpgact':'0','client-request-id':crypto.randomUUID(),'correlationId':crypto.randomUUID().replace(/-/g,''),
              'Origin':'https://signup.live.com'},
            body: JSON.stringify({continuationToken:tok,
              riskProviderMetadata:[{riskProvider:'Human',px3,pxde,pxvid}],
              msaRiskVerifySignature:{memberName:email,siteId:'',uiFlavor:'Web',appId:'',birthdate:'10:03:2002',firstName:'Test',lastName:'User',countryCode:'ID',verificationCode:'',deviceDetails:{isRdm:false},action:'SignUp'}})});
          return {status:r.status, text: await r.text()};
        }""", {'tok':init['continuationToken'],'px3':ck.get('_px3',''),'pxde':ck.get('_pxde',''),'pxvid':ck.get('_pxvid',''),'canary':c2,'hpgid':hpgid,'email':'zxcvbnmasdfgh123@hotmail.com'})
        print('verify', ver['status'], ver['text'][:500])
        await b.close()
asyncio.run(main())
