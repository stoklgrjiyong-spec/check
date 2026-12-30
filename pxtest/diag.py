import requests, json, uuid, re
UA='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36'
s=requests.Session(); s.headers.update({'User-Agent':UA})
r=s.get('https://signup.live.com?lic=1')
canary=re.search(r'"apiCanary":"([^"]+)"',r.text).group(1).replace('\\u002b','+').replace('\\u002f','/')
uaid=str(uuid.uuid4())
base={'Origin':'https://signup.live.com','Referer':'https://signup.live.com/','client-request-id':uaid,'correlationId':uaid.replace('-',''),'Accept':'application/json','Content-Type':'application/json; charset=utf-8','hpgid':'200225','hpgact':'0','canary':canary}
for label, md in [('none',[]),('dummy',[{'riskProvider':'Human','px3':'a'*64+':x'*0,'pxde':'','pxvid':'8239b758-0491-11f2-8927-bae2eb28f29d'}])]:
    j=s.post('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/initialize',headers=base,json={'continuationToken':''}).json()
    body={'continuationToken':j['continuationToken'],'riskProviderMetadata':md,'msaRiskVerifySignature':{'memberName':'x@hotmail.com','siteId':'','uiFlavor':'Web','appId':'','birthdate':'10:03:2002','firstName':'A','lastName':'B','countryCode':'ID','verificationCode':'','deviceDetails':{'isRdm':False},'action':'SignUp'}}
    r=s.post('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/verify',headers=base,json=body)
    print(label, r.status_code, r.text[:300])
