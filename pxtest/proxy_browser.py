import asyncio, json, re, os
from playwright.async_api import async_playwright
PX='http://rdc7sgiyib-country-id:3kq5cos742@proxy.dahono.com:6969'
async def main():
    async with async_playwright() as p:
        b=await p.chromium.launch(headless=False,args=['--disable-blink-features=AutomationControlled'],proxy={'server':'http://proxy.dahono.com:6969','username':'rdc7sgiyib-country-id','password':'3kq5cos742'})
        ctx=await b.new_context(viewport={'width':1280,'height':800})
        pg=await ctx.new_page()
        await pg.goto('https://signup.live.com?lic=1',wait_until='domcontentloaded'); await pg.wait_for_timeout(3000)
        html=await pg.content()
        canary=re.search(r'"apiCanary":"([^"]+)"',html).group(1).replace('\\u002b','+').replace('\\u002f','/')
        hpgid=re.search(r'"hpgid":(\d+)',html).group(1)
        init=await pg.evaluate("""async ({canary,hpgid})=>{const cid=crypto.randomUUID();const r=await fetch('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/initialize',{method:'POST',credentials:'omit',headers:{'Content-Type':'application/json; charset=utf-8','Accept':'application/json','canary':canary,'hpgid':hpgid,'hpgact':'0','client-request-id':cid,'correlationId':cid.replace(/-/g,''),'Origin':'https://signup.live.com'},body:JSON.stringify({continuationToken:''})});return await r.json()}""",{'canary':canary,'hpgid':hpgid})
        url=init['riskInitializationData'][0]['humanSensorUrl']
        pg2=await ctx.new_page(); await pg2.goto(url); await pg2.wait_for_timeout(8000)
        ck={c['name']:c['value'] for c in await ctx.cookies('https://iframe.hsprotect.net')}
        print('ck',list(ck),'len',len(ck.get('_px3','')))
        ver=await pg.evaluate("""async ({tok,px3,pxde,pxvid,canary,hpgid,email})=>{const r=await fetch('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/verify',{method:'POST',credentials:'omit',headers:{'Content-Type':'application/json; charset=utf-8','Accept':'application/json','canary':canary,'hpgid':hpgid,'hpgact':'0','client-request-id':crypto.randomUUID(),'correlationId':crypto.randomUUID().replace(/-/g,''),'Origin':'https://signup.live.com'},body:JSON.stringify({continuationToken:tok,riskProviderMetadata:[{riskProvider:'Human',px3,pxde,pxvid}],msaRiskVerifySignature:{memberName:email,siteId:'',uiFlavor:'Web',appId:'',birthdate:'10:03:2002',firstName:'Test',lastName:'User',countryCode:'ID',verificationCode:'',deviceDetails:{isRdm:false},action:'SignUp'}})});return {s:r.status,t:(await r.text()).slice(0,300)}}""",{'tok':init['continuationToken'],'px3':ck.get('_px3',''),'pxde':ck.get('_pxde',''),'pxvid':ck.get('_pxvid',''),'canary':canary,'hpgid':hpgid,'email':'zxcvbnmasdfgh123@hotmail.com'})
        print('verify',ver['s'],ver['t'])
        await b.close()
asyncio.run(main())
