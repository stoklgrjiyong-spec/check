// Usage: node sensor.js <iframeUrl> <appid> [captcha]
const { JSDOM, CookieJar, VirtualConsole } = require('jsdom');
const APP_ID = process.argv[3] || 'PXzC5j78di';
const iframeUrl = process.argv[2];
const doCaptcha = process.argv[4] === 'captcha';
const u = new URL(iframeUrl);
const sessionId = u.searchParams.get('session_id') || '';

const jar = new CookieJar();
const vc = new VirtualConsole();
vc.on('jsdomError', e => { const m=e.message; if(!m.includes('getContext')) console.error('JSDOMERR', m.slice(0,300)); });
vc.on('error', (...a) => console.error('ERR', String(a[0]).slice(0,200)));

const html = `<!DOCTYPE html><html><head></head><body><div id="px-captcha" tabindex="0"></div></body></html>`;
const dom = new JSDOM(html, {
  url: iframeUrl, runScripts: 'dangerously', resources: 'usable',
  pretendToBeVisual: true, cookieJar: jar, virtualConsole: vc,
  beforeParse(w) {
    w._pxAppId = APP_ID;
    w._pxParam1 = sessionId;
    // MessageChannel polyfill
    w.MessageChannel = class MessageChannel {
      constructor(){ this.port1 = { onmessage:null }; this.port2 = { postMessage: (m)=>setTimeout(()=>{ if(this.port1.onmessage) this.port1.onmessage({data:m}); },0) }; }
    };
    Object.defineProperty(w.Navigator.prototype, 'sendBeacon', { value: function(url, data){ console.error('BEACON', url, String(data).slice(0,60)); return true; }, configurable:true });
    w.__errs=[]; w.addEventListener('error', e=>console.error('WINERR', e.message));
    w.HTMLCanvasElement.prototype.getContext = function(){ return {
      fillRect(){},fillText(){},arc(){},beginPath(){},closePath(){},fill(){},stroke(){},
      moveTo(){},lineTo(){},getImageData(){return {data:new Uint8ClampedArray(16)}},
      measureText(){return {width:10}},save(){},restore(){},translate(){},scale(){},rotate(){},
      createLinearGradient(){return {addColorStop(){}}}, globalAlpha:1, fillStyle:'', font:''
    }; };
    w.HTMLCanvasElement.prototype.toDataURL = ()=> 'data:image/png;base64,AAAA';
    w.requestAnimationFrame = (cb)=>setTimeout(()=>cb(Date.now()),16);
    w.cancelAnimationFrame = (id)=>clearTimeout(id);
  }
});
const w = dom.window;
const openOrig = w.XMLHttpRequest.prototype.open;
const sendOrig = w.XMLHttpRequest.prototype.send;
w.XMLHttpRequest.prototype.open = function(m,u,...rest){ this._u=u; this._m=m; return openOrig.call(this,m,u,...rest); };
w.XMLHttpRequest.prototype.send = function(b){
  const xhr=this;
  xhr.addEventListener('load', ()=>{
    if(String(xhr._u).includes('/api/v2/msft')) {
      try { const j=JSON.parse(xhr.responseText); console.error('MSFT_RESP', Object.keys(j), String(j.ob||'').slice(0,80)); } catch(e){}
    }
  });
  return sendOrig.call(this,b);
};

setTimeout(()=>{
  const s = w.document.createElement('script');
  s.src = 'https://client.hsprotect.net/'+APP_ID+'/main.min.js';
  w.document.head.appendChild(s);
}, 200);

function dump(){
  const c = jar.getCookieStringSync('https://iframe.hsprotect.net');
  const cj = {};
  for (const part of c.split('; ')) { const i=part.indexOf('='); if(i>0) cj[part.slice(0,i)]=part.slice(i+1); }
  return cj;
}
const WAIT = parseInt(process.env.PX_WAIT||'6000',10);
setTimeout(()=>{ console.log('PXCOOKIES='+JSON.stringify(dump())); process.exit(0); }, WAIT);
