#!/usr/bin/env python3
"""
Microsoft (MSA) account signup flow, extracted from microsoft.har.

Flow (matches the HAR):
  1. GET  https://signup.live.com?lic=1                 -> amsc cookie, apiCanary, hpgid
  2. POST .../risk/initialize (AAD common tenant)       -> Human sensor URL + continuationToken
  3. Mint PerimeterX/HUMAN token via px_sensor.js       -> _pxvid, _px3, _pxde, pxcts
  4. POST https://signup.live.com/API/CheckAvailableSigninNames?lic=1
  5. POST .../risk/verify  (riskProviderMetadata)       -> may return HumanCaptcha challenge
  6. POST https://signup.live.com/API/CreateAccount?lic=1
  7. POST https://login.live.com/ppsecure/post.srf      -> interrupt/credentialaction
  8. POST https://account.live.com/api/v1.0/auth/methods/email   -> sends OTP
  9. poll temp-mail API                                 -> OTP
 10. POST https://account.live.com/api/v1.0/auth/methods/email/activate
 11. POST https://login.live.com/ppsecure/post.srf (continue)
 12. POST https://privacynotice.account.microsoft.com/notice
 13. POST https://privacynotice.account.microsoft.com/recordnotice
 14. GET  https://login.live.com/login.srf?id=...        -> PPFT
 15. POST https://login.live.com/ppsecure/post.srf       -> NAP/ANON tokens -> account.microsoft.com

Usage:
  python3 msa_signup.py [--email user@domain] [--first Ryko] [--last Simancar]
                        [--password Xxxx] [--country ID] [--birth 10:03:2002]
"""
import argparse
import base64
import json
import os
import random
import re
import string
import subprocess
import sys
import time
import urllib.parse

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
SENSOR_JS = os.path.join(HERE, "px_sensor.js")
TENANT = "9188040d-6c67-4c5b-b112-36a304b66dad"
AAD = f"https://login.microsoftonline.com/{TENANT}"
TMAIL = "https://tmail.gozzxbenard.site"

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36")

CHROME_HEADERS = {
    "sec-ch-ua-platform": '"Linux"',
    "sec-ch-ua": '"Brave";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
    "sec-ch-ua-mobile": "?0",
    "Sec-GPC": "1",
    "Accept-Language": "en-US,en;q=0.9",
}


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def rand_str(n, alphabet=string.ascii_lowercase + string.digits):
    return "".join(random.choices(alphabet, k=n))


def rand_name():
    first = ["Ryko", "Dimas", "Bayu", "Arif", "Nanda", "Fajar", "Rizky", "Ilham", "Yoga", "Teguh"]
    last = ["Simancar", "Pratama", "Saputra", "Kurniawan", "Hidayat", "Wijaya", "Santoso", "Gunawan"]
    return random.choice(first), random.choice(last)


def unescape_js(s):
    return (s.replace("\\u002b", "+").replace("\\u002f", "/")
             .replace("\\u003a", ":").replace("\\u003d", "=")
             .replace("\\/", "/"))


class Signup:
    def __init__(self, args):
        self.a = args
        px = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
        self.s = requests.Session()
        if px:
            self.s.proxies = {"http": px, "https": px}
            self.s.headers.update({"Connection": "keep-alive"})
            log(f"[net] using proxy")
        self.s.headers.update({"User-Agent": UA, **CHROME_HEADERS})
        self.uaid = None
        self.hpgid = "200225"
        self.canary = ""
        self.cont_token = ""
        self.px = {}

    # ---- headers helper -------------------------------------------------
    def aad_headers(self, canary=None, cross_site=True):
        cid = self.uaid or rand_str(32, "0123456789abcdef")
        h = {
            "Origin": "https://signup.live.com",
            "Referer": "https://signup.live.com/",
            "client-request-id": cid,
            "correlationId": cid.replace("-", ""),
            "Accept": "application/json",
            "Content-Type": "application/json; charset=utf-8",
            "hpgid": self.hpgid,
            "hpgact": "0",
            "canary": canary or self.canary,
            "Sec-Fetch-Site": "cross-site" if cross_site else "same-origin",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Dest": "empty",
        }
        return h

    # ---- 1. signup page ------------------------------------------------
    def load_signup_page(self):
        r = self.s.get("https://signup.live.com?lic=1", headers={"Referer": "https://signup.live.com/"})
        r.raise_for_status()
        html = r.text
        m = re.search(r'"apiCanary":"([^"]+)"', html)
        self.canary = unescape_js(m.group(1)) if m else ""
        m2 = re.search(r'"hpgid":(\d+)', html)
        if m2:
            self.hpgid = m2.group(1)
        log(f"[1] signup page ok, canary={bool(self.canary)} hpgid={self.hpgid}")
        return html

    # ---- 1b. device fingerprint (fpt/cfp) ------------------------------
    def fingerprint(self):
        from uuid import uuid4
        self.uaid = str(uuid4())
        # HAR entry 4: uaid cookie on .live.com
        self.s.cookies.set("uaid", self.uaid, domain=".live.com", path="/")
        cid = "33e01921-4d64-4f8c-a055-5bdaffd5e33d"
        r = self.s.get(f"https://fpt.live.com?session_id={self.uaid}&CustomerId={cid}&PageId=SU")
        log(f"[1b] fpt.live: {r.status_code} cookies={[c for c in self.s.cookies if 'live' in c.domain]}")
        self.s.get(f"https://fpt.live.com/Images/Clear.PNG?ctx=jscb1.0&session_id={self.uaid}&CustomerId={cid}&esi=YnVh")
        fid = str(uuid4())
        self.s.get(f"https://df.cfp.microsoft.com/Clear.HTML?ctx=Ls1.0&wl=False&session_id={self.uaid}&id={fid}&w=8DF66")
        self.s.post("https://signup.live.com/API/EvaluateExperimentAssignments", json={"clientExperiments": []})

    def _preflight(self, url):
        h = {
            "Origin": "https://signup.live.com",
            "Referer": "https://signup.live.com/",
            "Accept": "*/*",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "canary,client-request-id,content-type,correlationid,hpgact,hpgid",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "cross-site",
            "Sec-Fetch-Dest": "empty",
        }
        return self.s.options(url, headers=h)

    # ---- 2. risk initialize --------------------------------------------
    def risk_initialize(self):
        if not self.uaid:
            self.uaid = str(__import__("uuid").uuid4())
        self._preflight(f"{AAD}/api/v1.0/risk/initialize")
        r = self.s.post(f"{AAD}/api/v1.0/risk/initialize",
                        headers=self.aad_headers(), json={"continuationToken": ""})
        j = r.json()
        data = j.get("riskInitializationData") or []
        if not data:
            raise RuntimeError(f"risk/initialize failed: {r.status_code} {r.text[:300]}")
        sensor_url = data[0]["humanSensorUrl"]
        self.cont_token = j["continuationToken"]
        log(f"[2] risk init ok -> {sensor_url}")
        return sensor_url

    # ---- 3. mint PerimeterX token --------------------------------------
    def mint_px(self, sensor_url):
        from minter import mint
        cookies = mint(sensor_url, mode=self.a.px_mode, wait=self.a.px_wait, log=log)
        if not cookies.get("_px3"):
            raise RuntimeError(f"PX mint produced no _px3: {sorted(cookies)}")
        self.px = cookies
        log(f"[3] PX cookies: {sorted(cookies)} (_px3 len={len(cookies.get('_px3',''))})")
        return cookies

    # ---- 4. check available --------------------------------------------
    def check_available(self, email):
        h = self.aad_headers()
        h["Origin"] = "https://signup.live.com"
        h["Referer"] = "https://signup.live.com/?lic=1"
        h["Sec-Fetch-Site"] = "same-origin"
        h["canary"] = self.canary
        payload = {
            "includeSuggestions": True, "signInName": email, "uiflvr": 1001,
            "scid": 100118, "uaid": self.uaid, "hpgid": int(self.hpgid),
        }
        r = self.s.post("https://signup.live.com/API/CheckAvailableSigninNames?lic=1",
                        headers=h, json=payload)
        j = r.json()
        if j.get("apiCanary"):
            self.canary = j["apiCanary"]
        log(f"[4] CheckAvailable: {r.status_code} isAvailable={j.get('isAvailable')}")
        return j

    # ---- 5. risk verify ------------------------------------------------
    def risk_verify(self, email, first, last, birth, country, token=None, challenge_solution=None):
        md = [{
            "riskProvider": "Human",
            "px3": self.px.get("_px3", ""),
            "pxde": self.px.get("_pxde", ""),
            "pxvid": self.px.get("_pxvid", ""),
        }]
        sig = {
            "memberName": email, "siteId": "", "uiFlavor": "Web", "appId": "",
            "birthdate": birth, "firstName": first, "lastName": last,
            "countryCode": country, "verificationCode": "",
            "deviceDetails": {"isRdm": False}, "action": "SignUp",
        }
        body = {"continuationToken": token or self.cont_token,
                "riskProviderMetadata": md, "msaRiskVerifySignature": sig}
        if challenge_solution:
            body["challengeSolution"] = challenge_solution
        self._preflight(f"{AAD}/api/v1.0/risk/verify")
        r = self.s.post(f"{AAD}/api/v1.0/risk/verify",
                        headers=self.aad_headers(), json=body)
        j = r.json()
        log(f"[5] risk/verify: {r.status_code} state={j.get('state')}")
        if r.status_code != 200:
            log("    error:", json.dumps(j)[:400])
        if j.get("continuationToken"):
            self.cont_token = j["continuationToken"]
        return r.status_code, j

    # ---- 6. create account ---------------------------------------------
    def create_account(self, email, first, last, password, birth, country, ts):
        body = {
            "BirthDate": birth,
            "CheckAvailStateMap": [f"{email}:false"],
            "Country": country,
            "EvictionWarningShown": [],
            "FirstName": first,
            "IsRDM": False,
            "IsOptOutEmailDefault": False,
            "IsOptOutEmailShown": 1,
            "IsOptOutEmail": True,
            "IsUserConsentedToChinaPIPL": False,
            "LastName": last,
            "LW": 1,
            "MemberName": email,
            "RequestTimeStamp": ts,
            "ReturnUrl": "",
            "SignupReturnUrl": "",
            "SuggestedAccountType": "EASI",
            "SiteId": "",
            "VerificationCodeSlt": "",
            "WReply": "",
            "MemberNameChangeCount": 1,
            "MemberNameAvailableCount": 1,
            "MemberNameUnavailableCount": 0,
            "Password": password,
            "ContinuationToken": self.cont_token,
        }
        h = self.aad_headers()
        h["Origin"] = "https://signup.live.com"
        h["Referer"] = "https://signup.live.com/?lic=1"
        h["Sec-Fetch-Site"] = "same-origin"
        r = self.s.post("https://signup.live.com/API/CreateAccount?lic=1", headers=h, json=body)
        j = r.json()
        log(f"[6] CreateAccount: {r.status_code} redirect={str(j.get('redirectUrl'))[:100]}")
        if r.status_code != 200 or "redirectUrl" not in j:
            log("    error:", json.dumps(j)[:400])
        return r.status_code, j

    # ---- generic "Continue" form forwarding (fmHF pages) ----------------
    def follow_continue(self, resp, referer=None, stop_on=None):
        """MSA returns HTML pages with <form name=fmHF action=...> hidden inputs.
        POST them like the browser's onload DoSubmit(). Returns final HTML."""
        for _ in range(15):
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location")
                if not loc:
                    break
                if stop_on and stop_on in loc:
                    log(f"    stop on redirect: {loc[:100]}")
                    return resp
                resp = self.s.get(loc, headers={"Referer": referer} if referer else None)
                referer = loc
                continue
            html = resp.text
            if "fmHF" not in html:
                return resp
            m = re.search(r'<form[^>]*name="fmHF"[^>]*action="([^"]+)"', html)
            if not m:
                return resp
            action = m.group(1).replace("&amp;", "&")
            fields = {}
            for im in re.finditer(r'<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"', html):
                fields[im.group(1)] = im.group(2).replace("&amp;", "&")
            log(f"    fmHF -> {action[:90]}")
            resp = self.s.post(action, data=fields,
                               headers={"Referer": referer or "https://login.live.com/",
                                        "Content-Type": "application/x-www-form-urlencoded"})
            referer = action
        return resp

    # ---- 8-11. email OTP activation ------------------------------------
    def poll_otp(self, email, timeout=90):
        t0 = time.time()
        while time.time() - t0 < timeout:
            try:
                r = self.s.get(f"{TMAIL}/api/link",
                               params={"email": email, "page": 1}, timeout=15)
                j = r.json()
                for m in j.get("messages", []):
                    raw = m.get("body", "")
                    try:
                        txt = base64.b64decode(raw).decode("utf-8", "ignore")
                    except Exception:
                        txt = raw
                    # Microsoft security code: 6-digit; prefer ones near "code"
                    codes = re.findall(r"\b(\d{6})\b", txt)
                    if codes:
                        # take code that appears closest to 'code'
                        log(f"[9] OTP found: {codes[-1]}")
                        return codes[-1]
            except Exception as e:
                log("    poll err:", str(e)[:120])
            time.sleep(3)
        return None

    def main(self):
        first, last = (self.a.first, self.a.last) if self.a.first else rand_name()
        birth = self.a.birth
        country = self.a.country
        email = self.a.email or (rand_str(12) + "@hotmail.com")
        password = self.a.password or ("Pw" + rand_str(12) + "!aA")
        ts = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())

        self.load_signup_page()
        self.fingerprint()
        sensor_url = self.risk_initialize()
        self.mint_px(sensor_url)

        avail = self.check_available(email)
        if not avail.get("isAvailable"):
            log("    email not available, generating new one")
            email = rand_str(12) + "@hotmail.com"
            self.check_available(email)

        code, ver = self.risk_verify(email, first, last, birth, country)
        if code != 200:
            log("!! risk/verify rejected (IP/environment risk). Stopping before CreateAccount.")
            return None

        code, cj = self.create_account(email, first, last, password, birth, country, ts)
        if code != 200 or "redirectUrl" not in cj:
            return None

        # 7. post.srf with slt -> interrupt/credentialaction
        redirect = cj["redirectUrl"]
        slt = cj["slt"]
        r = self.s.post(redirect, data={"slt": slt},
                        headers={"Content-Type": "application/x-www-form-urlencoded"})
        r = self.follow_continue(r, referer="https://signup.live.com/")
        log(f"[7] post-create: {r.status_code} {r.url[:80]}")

        # 9/10. activate with email OTP
        r = self.s.get(f"{TMAIL}/api/link", params={"email": email, "page": 1})
        # request email method
        m = re.search(r'"continuationToken":"([^"]+)"', r.text)
        r2 = self.s.get(f"{TMAIL}/api/link", params={"email": email, "page": 1})
        # the email API endpoint is called from account.live.com page; token is the post.srf URL
        # find posturl/continuation from current page
        cont = self._find_continuation(r)
        if not cont:
            log("!! could not find continuationToken for email activation")
            return None
        r = self.s.post("https://account.live.com/api/v1.0/auth/methods/email",
                        json={"email": email, "continuationToken": cont})
        ej = r.json()
        log(f"[8] email method: {r.status_code} action={ej.get('action')}")
        otp = self.poll_otp(email)
        if not otp:
            log("!! OTP not received")
            return None
        cont2 = ej.get("continuationToken", cont)
        body = {
            "activationDetails": {"displayName": email, "id": email, "otp": otp},
            "otp": otp,
            "continuationToken": cont2,
        }
        r = self.s.post("https://account.live.com/api/v1.0/auth/methods/email/activate", json=body)
        aj = r.json()
        log(f"[9] activate: {r.status_code} state={aj.get('state')}")
        if r.status_code != 200:
            log("    ", json.dumps(aj)[:300])
            return None

        # 11. continue post.srf
        cont3 = aj.get("continuationToken") or cont2
        r = self.s.post(cont3, data={"slt": aj.get("slt", ""), "canary": aj.get("apiCanary", ""),
                                     "continuationToken": cont3},
                        headers={"Content-Type": "application/x-www-form-urlencoded"})
        r = self.follow_continue(r)
        log(f"[11] continue: {r.status_code} {r.url[:80]}")

        # 12. privacy notice POST (form in fmHF) then recordnotice
        html = r.text
        m = re.search(r'name="(code)" id="code" value="([^"]+)"', html)
        cid = re.search(r'name="(correlation_id)" id="correlation_id" value="([^"]+)"', html)
        if m and cid:
            r = self.s.post(
                "https://privacynotice.account.microsoft.com/notice",
                data={"correlation_id": cid.group(2), "code": m.group(2)},
                headers={"Content-Type": "application/x-www-form-urlencoded"})
            log(f"[12] privacy notice: {r.status_code}")
            self.s.post("https://privacynotice.account.microsoft.com/recordnotice",
                        data={"correlation_id": cid.group(2), "code": m.group(2)},
                        headers={"Content-Type": "application/x-www-form-urlencoded"})

        # 14. login.srf?id=...&opid=... -> PPFT -> post.srf -> NAP/ANON
        loc_m = re.search(r'id=(\d+)&opid=([0-9A-F]+)&opidt=(\d+)', html + r.headers.get("Location", ""))
        if loc_m:
            url = f"https://login.live.com/login.srf?id={loc_m.group(1)}&opid={loc_m.group(2)}&opidt={loc_m.group(3)}"
            r = self.s.get(url)
            ppft = re.search(r'name="PPFT"[^>]*value="([^"]+)"', r.text) or \
                   re.search(r'id="i0327"[^>]*value="([^"]+)"', r.text) or \
                   re.search(r'"sFT":"([^"]+)"', r.text)
            if ppft:
                post = (f"https://login.live.com/ppsecure/post.srf?mkt=en-US&id={loc_m.group(1)}"
                        f"&uaid={self.uaid}&pid=0&opid={loc_m.group(2)}&route=C527_SN1")
                r = self.s.post(post, data={"PPFT": ppft.group(1), "LoginOptions": "3", "type": "28"},
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
                log(f"[15] final post.srf: {r.status_code} {'NAP' in r.text}")
        return {"email": email, "password": password, "first": first, "last": last,
                "birth": birth, "country": country}

    def _find_continuation(self, r):
        for txt in (r.text, str(r.headers.get("Location", ""))):
            m = re.search(r'(https://login\.live\.com/ppsecure/post\.srf\?[^"\s<>]+)', txt)
            if m:
                return m.group(1).replace("&amp;", "&")
        return None


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--email")
    ap.add_argument("--first")
    ap.add_argument("--last")
    ap.add_argument("--password")
    ap.add_argument("--country", default="ID")
    ap.add_argument("--birth", default="10:03:2002")
    ap.add_argument("--px-wait", default="6000")
    ap.add_argument("--px-mode", default="jsdom", choices=["jsdom", "browser"])
    return ap.parse_args()


if __name__ == "__main__":
    res = Signup(parse_args()).main()
    if res:
        print(json.dumps(res, indent=2))
