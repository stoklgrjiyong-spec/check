import requests, json, uuid, re, asyncio, random, string
from playwright.async_api import async_playwright
UA='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36'
s=requests.Session(); s.headers.update({'User-Agent':UA})
r=s.get('https://signup.live.com?lic=1')
canary=re.search(r'"apiCanary":"([^"]+)"',r.text).group(1).replace('\\u002b','+').replace('\\u002f','/')
uaid=str(uuid.uuid4())
base={'Origin':'https://signup.live.com','Referer':'https://signup.live.com/','client-request-id':uaid,'correlationId':uaid.replace('-',''),'Accept':'application/json','Content-Type':'application/json; charset=utf-8','hpgid':'200225','hpgact':'0','canary':canary}
j=s.post('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/initialize',headers=base,json={'continuationToken':''}).json()
url=j['riskInitializationData'][0]['humanSensorUrl']
async def main():
    async with async_playwright() as p:
        b=await p.chromium.launch(headless=False,args=['--disable-blink-features=AutomationControlled'])
        ctx=await b.new_context(user_agent=UA,viewport={'width':1280,'height':800})
        pg=await ctx.new_page()
        await pg.goto(url)
        await pg.wait_for_timeout(7000)
        ck={c['name']:c['value'] for c in await ctx.cookies('https://iframe.hsprotect.net')}
        print('ck',list(ck), 'px3len',len(ck.get('_px3','')))
        await b.close()
        return ck
ck=asyncio.run(main())
name=''.join(random.choices(string.ascii_lowercase+string.digits,k=12)); email=name+'@hotmail.com'
h2=dict(base); h2['Sec-Fetch-Site']='same-origin'; h2['Referer']='https://signup.live.com/?lic=1'
j2=s.post('https://signup.live.com/API/CheckAvailableSigninNames?lic=1',headers=h2,json={"includeSuggestions":True,"signInName":email,"uiflvr":1001,"scid":100118,"uaid":uaid,"hpgid":200225}).json()
base['canary']=j2.get('apiCanary',canary)
body={'continuationToken':j['continuationToken'],
 'riskProviderMetadata':[{'riskProvider':'Human','px3':ck.get('_px3',''),'pxde':ck.get('_pxde',''),'pxvid':ck.get('_pxvid','')}],
 'msaRiskVerifySignature':{'memberName':email,'siteId':'','uiFlavor':'Web','appId':'','birthdate':'10:03:2002','firstName':'Test','lastName':'User','countryCode':'ID','verificationCode':'','deviceDetails':{'isRdm':False},'action':'SignUp'}}
r=s.post('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/verify',headers=base,json=body)
print(r.status_code, r.text[:500])
