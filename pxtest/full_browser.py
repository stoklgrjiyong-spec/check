# Full signup INSIDE Chromium: all requests from page context (real TLS, real cookies, real fingerprint)
import asyncio, re, json, random, string, uuid
from playwright.async_api import async_playwright
PX='http://rdc7sgiyib-country-id:3kq5cos742@proxy.dahono.com:6969'
async def main():
    async with async_playwright() as p:
        b=await p.chromium.launch(headless=False,args=['--disable-blink-features=AutomationControlled'],
            proxy={'server':'http://proxy.dahono.com:6969','username':'rdc7sgiyib-country-id','password':'3kq5cos742'})
        ctx=await b.new_context(viewport={'width':1280,'height':800})
        pg=await ctx.new_page()
        await pg.goto('https://signup.live.com?lic=1',wait_until='domcontentloaded')
        await pg.wait_for_timeout(4000)
        email=''.join(random.choices(string.ascii_lowercase+string.digits,k=10))+'@hotmail.com'
        # Run ENTIRE signup flow from page JS (exactly like the site's own code does)
        res=await pg.evaluate("""async (email) => {
          const out={};
          const html=document.documentElement.innerHTML;
          const m=html.match(/"apiCanary":"([^"]+)"/);
          const canary=m?m[1].replace(/\\\\u002b/g,'+').replace(/\\\\u002f/g,'/'):'';
          const hp=(html.match(/"hpgid":(\\d+)/)||[])[1]||'200225';
          out.canary=!!canary;
          const cid=crypto.randomUUID();
          const H={'Content-Type':'application/json; charset=utf-8','Accept':'application/json','canary':canary,'hpgid':hp,'hpgact':'0','client-request-id':cid,'correlationId':cid.replace(/-/g,''),'Origin':'https://signup.live.com'};
          const init=await (await fetch('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/initialize',{method:'POST',credentials:'omit',headers:H,body:JSON.stringify({continuationToken:''})})).json();
          out.initState=init.state;
          const sensorUrl=init.riskInitializationData[0].humanSensorUrl;
          // open iframe in-page so PX runs in the real DOM with parent context
          const ifr=document.createElement('iframe');
          ifr.src=sensorUrl; ifr.style.cssText='width:400px;height:300px';
          document.body.appendChild(ifr);
          await new Promise(r=>setTimeout(r,9000));
          // read cookies set on hsprotect via document (third-party blocked?) - use frames access may fail; instead rely on PX beacon and read _px3 from the iframe's own JS? Use postMessage listener the iframe provides (cookie messages)
          let pxc={};
          await new Promise(res=>{
            const h=e=>{try{const d=typeof e.data==='string'?JSON.parse(e.data):e.data;if(d&&d.type==='cookie'){pxc[d.name]=d.value;}}catch(_){}
            };
            window.addEventListener('message',h);
            setTimeout(res,4000);
          });
          out.pxKeys=Object.keys(pxc);
          // Get cookies via CDP-visible jar: fetch from page? read via document.cookie of iframe (same-origin to hsprotect only)
          out.ck={};
          try{ const f=ifr.contentDocument; if(f) out.ck=f.cookie; }catch(e){ out.ckErr=String(e).slice(0,80); }
          // verify with px tokens we captured
          const v=await (await fetch('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/verify',{method:'POST',credentials:'omit',headers:{...H,canary:canary,'client-request-id':cid,'correlationId':cid.replace(/-/g,'')},body:JSON.stringify({continuationToken:init.continuationToken,riskProviderMetadata:[{riskProvider:'Human',px3:pxc['_px3']||'',pxde:pxc['_pxde']||'',pxvid:pxc['_pxvid']||''}],msaRiskVerifySignature:{memberName:email,siteId:'',uiFlavor:'Web',appId:'',birthdate:'10:03:2002',firstName:'Test',lastName:'User',countryCode:'ID',verificationCode:'',deviceDetails:{isRdm:false},action:'SignUp'}})}));
          out.verify={s:v.status,t:(await v.text()).slice(0,300)};
          return out;
        }""", email)
        print(json.dumps(res,indent=1)[:1500])
        await b.close()
asyncio.run(main())
