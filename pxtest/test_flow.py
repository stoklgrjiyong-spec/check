import requests, json, uuid, subprocess, os, re, time
UA='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36'
s=requests.Session()
s.headers.update({'User-Agent':UA,'Accept-Language':'en-US,en;q=0.9'})
r=s.get('https://signup.live.com?lic=1')
print('signup',r.status_code, dict(s.cookies).keys())
cid=str(uuid.uuid4())
h={'Origin':'https://signup.live.com','Referer':'https://signup.live.com/','client-request-id':cid,'correlationId':cid.replace('-',''),'Accept':'application/json','Content-Type':'application/json; charset=utf-8','Sec-Fetch-Site':'cross-site','Sec-Fetch-Mode':'cors','Sec-Fetch-Dest':'empty'}
r=s.post('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/initialize',headers=h,json={'continuationToken':''})
j=r.json(); print('init',r.status_code, j['riskInitializationData'])
url=j['riskInitializationData'][0]['humanSensorUrl']
out=subprocess.run(['node','/root/microsoft/pxtest/sensor.js',url,'PXzC5j78di'],capture_output=True,text=True,timeout=30)
print('sensor stderr:',out.stderr[:400])
m=re.search(r'PXCOOKIES=(.*)',out.stdout)
cookies=json.loads(m.group(1)) if m else {}
print('PX cookies keys', cookies.keys())
body={'continuationToken':j['continuationToken'],
 'riskProviderMetadata':[{'riskProvider':'Human','px3':cookies.get('_px3',''),'pxde':cookies.get('_pxde',''),'pxvid':cookies.get('_pxvid','')}],
 'msaRiskVerifySignature':{'memberName':'testabcxyz123@hotmail.com','siteId':'','uiFlavor':'Web','appId':'','birthdate':'10:03:2002','firstName':'Test','lastName':'User','countryCode':'ID','verificationCode':'','deviceDetails':{'isRdm':False},'action':'SignUp'}}
r=s.post('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/verify',headers=h,json=body)
print('verify',r.status_code, r.text[:800])
