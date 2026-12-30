import requests, json, uuid, re, subprocess, random, string
UA='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36'
s=requests.Session(); s.headers.update({'User-Agent':UA,'Accept-Language':'en-US,en;q=0.9'})
r=s.get('https://signup.live.com?lic=1')
t=r.text
canary=re.search(r'"apiCanary":"([^"]+)"',t).group(1).replace('\\u002b','+').replace('\\u002f','/').replace('\\u003a',':').replace('\\u003d','=')
uaid=str(uuid.uuid4())
base={'Origin':'https://signup.live.com','Referer':'https://signup.live.com/','client-request-id':uaid,'correlationId':uaid.replace('-',''),'Accept':'application/json','Content-Type':'application/json; charset=utf-8','sec-ch-ua-platform':'"Linux"','sec-ch-ua':'"Brave";v="159", "Not/A)Brand";v="8", "Chromium";v="159"','sec-ch-ua-mobile':'?0','Sec-GPC':'1','Sec-Fetch-Site':'cross-site','Sec-Fetch-Mode':'cors','Sec-Fetch-Dest':'empty','hpgid':'200225','hpgact':'0','canary':canary}
j=s.post('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/initialize',headers=base,json={'continuationToken':''}).json()
print('init keys',j.keys(), j.get('state'))
url=j['riskInitializationData'][0]['humanSensorUrl']
print('sensor url',url)
# extract session id from url and compare with correlationId
sid=re.search(r'session_id=([0-9a-f-]+)',url).group(1)
print('session_id',sid,'correlationId',uaid)
# Check available with unique email
name=''.join(random.choices(string.ascii_lowercase+string.digits,k=12))
email=name+'@hotmail.com'
h2=dict(base); h2['Sec-Fetch-Site']='same-origin'; h2['Referer']='https://signup.live.com/?lic=1'
r=s.post('https://signup.live.com/API/CheckAvailableSigninNames?lic=1',headers=h2,json={"includeSuggestions":True,"signInName":email,"uiflvr":1001,"scid":100118,"uaid":uaid,"hpgid":200225})
j2=r.json(); print('avail',r.status_code,j2.get('isAvailable'))
canary2=j2.get('apiCanary','')
# sensor
out=subprocess.run(['node','/root/microsoft/pxtest/sensor.js',url,'PXzC5j78di'],capture_output=True,text=True,timeout=40,env={**__import__('os').environ,'PX_WAIT':'6000'})
ck=json.loads(re.search(r'PXCOOKIES=(.*)',out.stdout).group(1))
print('ck keys',ck.keys())
h3=dict(base); h3['canary']=canary2
sig={'memberName':email,'siteId':'','uiFlavor':'Web','appId':'','birthdate':'10:03:2002','firstName':'Test','lastName':'User','countryCode':'ID','verificationCode':'','deviceDetails':{'isRdm':False},'action':'SignUp'}
body={'continuationToken':j['continuationToken'],'riskProviderMetadata':[{'riskProvider':'Human','px3':ck.get('_px3',''),'pxde':ck.get('_pxde',''),'pxvid':ck.get('_pxvid','')}],'msaRiskVerifySignature':sig}
r=s.post('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/verify',headers=h3,json=body)
print('verify',r.status_code,r.text[:400])
