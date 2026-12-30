import re, json, subprocess, os, random, string
from curl_cffi import requests as creq
PX="http://rdc7sgiyib-country-id:3kq5cos742@proxy.dahono.com:6969"
UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
s=creq.Session(impersonate="chrome131", proxy=PX)
r=s.get("https://signup.live.com?lic=1")
canary=re.search(r'"apiCanary":"([^"]+)"',r.text).group(1).replace('\\u002b','+').replace('\\u002f','/')
import uuid
uaid=str(uuid.uuid4())
base={"Origin":"https://signup.live.com","Referer":"https://signup.live.com/","client-request-id":uaid,"correlationId":uaid.replace("-",""),"Accept":"application/json","Content-Type":"application/json; charset=utf-8","hpgid":"200225","hpgact":"0","canary":canary,"Sec-Fetch-Site":"cross-site","Sec-Fetch-Mode":"cors","Sec-Fetch-Dest":"empty"}
j=s.post("https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/initialize",headers=base,json={"continuationToken":""}).json()
url=j['riskInitializationData'][0]['humanSensorUrl']
env=dict(os.environ,PX_WAIT="7000",NODE_PATH="/root/microsoft/pxtest/node_modules",PX_PROXY=PX,HTTPS_PROXY=PX)
out=subprocess.run(["node","/root/microsoft/px_browser.js",url,PX],capture_output=True,text=True,timeout=90,env=env)
ck=json.loads(out.stdout.strip().splitlines()[-1])
print("ck",list(ck),len(ck.get("_px3","")))
h2=dict(base); h2["Sec-Fetch-Site"]="same-origin"; h2["Referer"]="https://signup.live.com/?lic=1"
email="".join(random.choices(string.ascii_lowercase+string.digits,k=10))+"@hotmail.com"
j2=s.post("https://signup.live.com/API/CheckAvailableSigninNames?lic=1",headers=h2,json={"includeSuggestions":True,"signInName":email,"uiflvr":1001,"scid":100118,"uaid":uaid,"hpgid":200225}).json()
base["canary"]=j2.get("apiCanary",canary)
sig={"memberName":email,"siteId":"","uiFlavor":"Web","appId":"","birthdate":"10:03:2002","firstName":"Test","lastName":"User","countryCode":"ID","verificationCode":"","deviceDetails":{"isRdm":False},"action":"SignUp"}
body={"continuationToken":j["continuationToken"],"riskProviderMetadata":[{"riskProvider":"Human","px3":ck.get("_px3",""),"pxde":ck.get("_pxde",""),"pxvid":ck.get("_pxvid","")}],"msaRiskVerifySignature":sig}
r=s.post("https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/verify",headers=base,json=body)
print("verify",r.status_code,r.text[:300])
