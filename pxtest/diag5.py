import json, uuid, re, subprocess, os, random, string
from curl_cffi import requests
UA='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36'
s=requests.Session(impersonate='chrome131'); s.headers.update({'Accept-Language':'en-US,en;q=0.9'})
r=s.get('https://signup.live.com?lic=1')
t=r.text
canary=re.search(r'"apiCanary":"([^"]+)"',t).group(1).replace('\\u002b','+').replace('\\u002f','/')
hpgid=re.search(r'"hpgid":(\d+)',t).group(1)
uaid=str(uuid.uuid4())
base={'Origin':'https://signup.live.com','Referer':'https://signup.live.com/','client-request-id':uaid,'correlationId':uaid.replace('-',''),'Accept':'application/json','Content-Type':'application/json; charset=utf-8','sec-ch-ua-platform':'"Linux"','sec-ch-ua':'"Brave";v="159", "Not/A)Brand";v="8", "Chromium";v="159"','sec-ch-ua-mobile':'?0','Sec-GPC':'1','Sec-Fetch-Site':'cross-site','Sec-Fetch-Mode':'cors','Sec-Fetch-Dest':'empty','hpgid':hpgid,'hpgact':'0','canary':canary}
j=s.post('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/initialize',headers=base,json={'continuationToken':''}).json()
url=j['riskInitializationData'][0]['humanSensorUrl']
# sensor with longer wait for a stronger token
out=subprocess.run(['node','/root/microsoft/pxtest/sensor.js',url,'PXzC5j78di'],capture_output=True,text=True,timeout=40,env={**os.environ,'PX_WAIT':'8000'})
ck=json.loads(re.search(r'PXCOOKIES=(.*)',out.stdout).group(1))
name=''.join(random.choices(string.ascii_lowercase+string.digits,k=12)); email=name+'@hotmail.com'
sig={'memberName':email,'siteId':'','uiFlavor':'Web','appId':'','birthdate':'10:03:2002','firstName':'Test','lastName':'User','countryCode':'ID','verificationCode':'','deviceDetails':{'isRdm':False},'action':'SignUp'}
body={'continuationToken':j['continuationToken'],'riskProviderMetadata':[{'riskProvider':'Human','px3':ck['_px3'],'pxde':ck['_pxde'],'pxvid':ck['_pxvid']}],'msaRiskVerifySignature':sig}
r=s.post('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/verify',headers=base,json=body)
print('verify:',r.status_code,r.text[:400])
print('px3 first 100:',ck['_px3'][:100])
