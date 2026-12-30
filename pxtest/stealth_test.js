// playwright-extra + stealth plugin
const { chromium: pw } = require('playwright-extra');
const stealth = require('puppeteer-extra-plugin-stealth')();
pw.use(stealth);
(async () => {
  const b = await pw.launch({ headless: false, args: ['--disable-blink-features=AutomationControlled'] });
  const ctx = await b.newContext({ viewport: { width: 1280, height: 800 } });
  const pg = await ctx.newPage();
  await pg.goto('https://signup.live.com?lic=1', { waitUntil: 'domcontentloaded' });
  await pg.waitForTimeout(3000);
  const res = await pg.evaluate(async () => {
    const html = document.documentElement.innerHTML;
    const m = html.match(/"apiCanary":"([^"]+)"/);
    const canary = m ? m[1].replace(/\\u002b/g, '+').replace(/\\u002f/g, '/') : '';
    const cid = crypto.randomUUID();
    const email = 'x' + Math.random().toString(36).slice(2, 12) + '@hotmail.com';
    const H = { 'Content-Type': 'application/json; charset=utf-8', 'Accept': 'application/json', 'canary': canary, 'hpgid': '200225', 'hpgact': '0', 'client-request-id': cid, 'correlationId': cid.replace(/-/g, ''), 'Origin': 'https://signup.live.com' };
    const init = await (await fetch('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/initialize', { method: 'POST', credentials: 'omit', headers: H, body: JSON.stringify({ continuationToken: '' }) })).json();
    const sensorUrl = init.riskInitializationData[0].humanSensorUrl;
    const ifr = document.createElement('iframe');
    ifr.src = sensorUrl; ifr.style.cssText = 'width:400px;height:300px';
    document.body.appendChild(ifr);
    await new Promise(r => setTimeout(r, 10000));
    let pxc = {};
    window.addEventListener('message', e => { try { const d = typeof e.data === 'string' ? JSON.parse(e.data) : e.data; if (d && d.type === 'cookie') pxc[d.name] = d.value; } catch (_) {} });
    await new Promise(r => setTimeout(r, 4000));
    const v = await (await fetch('https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/api/v1.0/risk/verify', { method: 'POST', credentials: 'omit', headers: H, body: JSON.stringify({ continuationToken: init.continuationToken, riskProviderMetadata: [{ riskProvider: 'Human', px3: pxc['_px3'] || '', pxde: pxc['_pxde'] || '', pxvid: pxc['_pxvid'] || '' }], msaRiskVerifySignature: { memberName: email, siteId: '', uiFlavor: 'Web', appId: '', birthdate: '10:03:2002', firstName: 'Test', lastName: 'User', countryCode: 'ID', verificationCode: '', deviceDetails: { isRdm: false }, action: 'SignUp' } }) }));
    return { s: v.status, t: (await v.text()).slice(0, 250), keys: Object.keys(pxc) };
  });
  console.log(JSON.stringify(res));
  await b.close();
})();
