const { JSDOM, CookieJar, VirtualConsole, ResourceLoader } = require('jsdom');
const http = require('http');

const APP_ID = process.env.PX_APPID || 'PXzC5j78di';
const iframeUrl = process.argv[2];
const vid = process.argv[3] || '';
const uuid = process.argv[4] || '';
const mode = process.argv[5] || 'client';

const jar = new CookieJar();
if (vid) jar.setCookieSync(`_pxvid=${vid}; Path=/`, 'https://iframe.hsprotect.net');

const vc = new VirtualConsole();
vc.on('jsdomError', e => console.error('JSDOMERR', e.message.slice(0,300)));
vc.on('error', (...a) => console.error('ERR', String(a[0]).slice(0,300)));

const html = `<!DOCTYPE html><html><head></head><body><div id="px-captcha" tabindex="0"></div></body></html>`;
const dom = new JSDOM(html, {
  url: iframeUrl,
  runScripts: 'dangerously',
  resources: 'usable',
  pretendToBeVisual: true,
  cookieJar: jar,
  virtualConsole: vc,
  beforeParse(w) {
    w._pxAppId = APP_ID;
    w._pxUuid = uuid;
    w._pxVid = vid;
    w._pxParam1 = new URL(iframeUrl).searchParams.get('session_id');
    w.MessageChannel = class { constructor(){ this.port1={}; this.port2={postMessage:()=>{}}; } };
    w.navigator.sendBeacon = (u,d)=>{ console.error('BEACON', u, String(d).slice(0,60)); return true; };
    // canvas 2d stub
    const origGetContext = w.HTMLCanvasElement.prototype.getContext;
    w.HTMLCanvasElement.prototype.getContext = function(type){ return {fillRect(){},fillText(){},arc(){},beginPath(){},closePath(){},fill(){},stroke(){},moveTo(){},lineTo(){},getImageData(){return {data:new Uint8ClampedArray(16)}},measureText(){return {width:10}},save(){},restore(){},translate(){},scale(){},rotate(){},createLinearGradient(){return {addColorStop(){}}}}; };
    w.HTMLCanvasElement.prototype.toDataURL = ()=> 'data:image/png;base64,AAAA';
  }
});
const w = dom.window;
const OrigOpen = w.XMLHttpRequest.prototype.open;
const OrigSend = w.XMLHttpRequest.prototype.send;
w.XMLHttpRequest.prototype.open = function(m,u,...rest){ this._u=u; this._m=m; return OrigOpen.call(this,m,u,...rest); };
w.XMLHttpRequest.prototype.send = function(b){
  const xhr=this;
  xhr.addEventListener('load', ()=>{ if(String(xhr._u).includes('/api/v2/msft')) console.error('RESP', String(xhr.responseText).slice(0,300)); });
  console.error('XHR', this._m, this._u, (b||'').toString().slice(0,80));
  return OrigSend.call(this,b);
};

setTimeout(()=>{
  const s = w.document.createElement('script');
  const base = mode==='client' ? 'https://client.hsprotect.net/'+APP_ID+'/main.min.js' : 'https://captcha.hsprotect.net/'+APP_ID+'/captcha.js?a=c&m=0&u='+uuid+'&v='+vid;
  s.src = base;
  s.onload = ()=>console.error('script loaded', base);
  w.document.head.appendChild(s);
}, 300);

setTimeout(()=>{
  console.error('COOKIES:', jar.getCookieStringSync('https://iframe.hsprotect.net').slice(0,600));
  process.exit(0);
}, 15000);
