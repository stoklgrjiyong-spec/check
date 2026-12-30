import requests, json, uuid, subprocess, re, time
UA='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36'
s=requests.Session(); s.headers.update({'User-Agent':UA,'Accept-Language':'en-US,en;q=0.9'})
r=s.get('https://signup.live.com?lic=1')
t=r.text
m=re.search(r'"apiCanary":"([^"]+)"',t)
canary=m.group(1).replace('\\u002b','+').replace('\\u002f','/').replace('\\u003a',':').replace('\\u003d','=') if m else ''
print('canary',canary[:40])
m2=re.search(r'"hpgid":(\d+)',t); hpgid=m2.group(1) if m2 else '200225'
uaid=str(uuid.uuid4())
base={'Origin':'https://signup.live.com','Referer':'https://signup.live.com/','client-request-id':uaid,'correlationId':uaid.replace('-',''),'Accept':'application/json','Content-Type':'application/json; charset=utf-8','sec-ch-ua-platform':'"Linux"','sec-ch-ua':'"Brave";v="159", "Not/A)Brand";v="8", "Chromium";v="159"','sec-ch-ua-mobile':'?0','Sec-GPC':'1','Sec-Fetch-Site':'cross-site','Sec-Fetch-Mode':'cors','Sec-Fetch-Dest':'empty','hpgid':hpgid,'hpgact':'0','canary':canary}
r=s.post('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/initialize',headers=base,json={'continuationToken':''})
j=r.json(); print('init',r.status_code, j.get('riskInitializationData',j))
url=j['riskInitializationData'][0]['humanSensorUrl']
out=subprocess.run(['node','/root/microsoft/pxtest/sensor.js',url,'PXzC5j78di'],capture_output=True,text=True,timeout=40)
print('stderr:',out.stderr[:300])
cookies=json.loads(re.search(r'PXCOOKIES=(.*)',out.stdout).group(1))
print('keys',cookies.keys())
email='testabcxyz123@hotmail.com'
h2=dict(base); h2['Origin']='https://signup.live.com'
r=s.post('https://signup.live.com/API/CheckAvailableSigninNames?lic=1',headers=h2,json={"includeSuggestions":True,"signInName":email,"uiflvr":1001,"scid":100118,"uaid":uaid,"hpgid":200225})
j2=r.json(); print('checkavail',r.status_code,j2.get('isAvailable'), j2.get('apiCanary','')[:30])
canary2=j2.get('apiCanary','')
h3=dict(base); h3['canary']=canary2
body={'continuationToken':j['continuationToken'],
 'riskProviderMetadata':[{'riskProvider':'Human','px3':cookies.get('_px3',''),'pxde':cookies.get('_pxde',''),'pxvid':cookies.get('_pxvid','')}],
 'msaRiskVerifySignature':{'memberName':email,'siteId':'','uiFlavor':'Web','appId':'','birthdate':'10:03:2002','firstName':'Test','lastName':'User','countryCode':'ID','verificationCode':'','deviceDetails':{'isRdm':False},'action':'SignUp'}}
r=s.post('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/verify',headers=h3,json=body)
print('verify',r.status_code, r.text[:700])
