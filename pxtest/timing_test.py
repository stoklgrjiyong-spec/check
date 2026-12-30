# Test timing hypothesis: HAR had ~35-45s between init and verify (sensor runs, human browses form). Our attempts verify in ~10s.
# Also test verify WITHOUT riskProviderMetadata at all but with proper timing, and with uiflvr field differences.
import asyncio, re, json, random, string
from playwright.async_api import async_playwright
async def main():
    async with async_playwright() as p:
        b=await p.chromium.launch(headless=False,args=['--disable-blink-features=AutomationControlled'])
        ctx=await b.new_context(viewport={'width':1280,'height':800})
        pg=await ctx.new_page()
        await pg.goto('https://signup.live.com?lic=1',wait_until='domcontentloaded')
        await pg.wait_for_timeout(3000)
        email=''.join(random.choices(string.ascii_lowercase+string.digits,k=10))+'@hotmail.com'
        res=await pg.evaluate("""async (email) => {
          const html=document.documentElement.innerHTML;
          const m=html.match(/"apiCanary":"([^"]+)"/);
          const canary=m?m[1].replace(/\\\\u002b/g,'+').replace(/\\\\u002f/g,'/'):'';
          const cid=crypto.randomUUID();
          const H={'Content-Type':'application/json; charset=utf-8','Accept':'application/json','canary':canary,'hpgid':'200225','hpgact':'0','client-request-id':cid,'correlationId':cid.replace(/-/g,''),'Origin':'https://signup.live.com'};
          const init=await (await fetch('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/initialize',{method:'POST',credentials:'omit',headers:H,body:JSON.stringify({continuationToken:''})})).json();
          // simulate human dwell: wait 30s
          await new Promise(r=>setTimeout(r,30000));
          const v=await (await fetch('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/verify',{method:'POST',credentials:'omit',headers:H,body:JSON.stringify({continuationToken:init.continuationToken,riskProviderMetadata:[],msaRiskVerifySignature:{memberName:email,siteId:'',uiFlavor:'Web',appId:'',birthdate:'10:03:2002',firstName:'Test',lastName:'User',countryCode:'ID',verificationCode:'',deviceDetails:{isRdm:false},action:'SignUp'}})}));
          return {s:v.status,t:(await v.text()).slice(0,300)};
        }""", email)
        print(res['s'],res['t'][:250])
        await b.close()
asyncio.run(main())
