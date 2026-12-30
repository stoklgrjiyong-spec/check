const { JSDOM, CookieJar, VirtualConsole } = require('jsdom');

const APP_ID = 'PXzC5j78di';
const iframeUrl = process.argv[2];
const vid = process.argv[3] || '';
const uuid = process.argv[4] || '';

const jar = new CookieJar();
if (vid) jar.setCookieSync(`_pxvid=${vid}; Path=/`, 'https://iframe.hsprotect.net');

const vc = new VirtualConsole();
vc.on('jsdomError', e => console.error('JSDOMERR', e.message.slice(0,200)));
vc.on('error', (...a) => console.error('ERR', String(a[0]).slice(0,200)));

const html = `<!DOCTYPE html><html><head></head><body><div id="px-captcha" tabindex="0"></div></body></html>`;
const dom = new JSDOM(html, {
  url: iframeUrl,
  runScripts: 'dangerously',
  resources: 'usable',
  pretendToBeVisual: true,
  cookieJar: jar,
  virtualConsole: vc,
});
const w = dom.window;
w._pxUuid = uuid;
w._pxVid = vid;
// mimic iframe page script essentials from HAR: set appId, params
w._pxParam1 = new URL(iframeUrl).searchParams.get('session_id');

// intercept XHR to log
const OrigOpen = w.XMLHttpRequest.prototype.open;
const OrigSend = w.XMLHttpRequest.prototype.send;
w.XMLHttpRequest.prototype.open = function(m,u,...rest){ this._u=u; this._m=m; return OrigOpen.call(this,m,u,...rest); };
w.XMLHttpRequest.prototype.send = function(b){ console.error('XHR', this._m, this._u, (b||'').toString().slice(0,80)); return OrigSend.call(this,b); };

// load main.min.js after a short delay (let page init)
setTimeout(()=>{
  const s = w.document.createElement('script');
  s.src = 'https://client.hsprotect.net/'+APP_ID+'/main.min.js';
  s.onload = ()=>console.error('main.min.js loaded');
  s.onerror = ()=>console.error('main.min.js FAILED');
  w.document.head.appendChild(s);
}, 500);

setTimeout(()=>{
  console.error('COOKIES iframe:', jar.getCookieStringSync('https://iframe.hsprotect.net'));
  console.error('COOKIES collector:', jar.getCookieStringSync('https://collector-pxzc5j78di.hsprotect.net'));
  process.exit(0);
}, 12000);
