const { JSDOM, CookieJar, VirtualConsole } = require('jsdom');
const APP_ID='PXzC5j78di';
const [,, iframeUrl, vid, uuid] = process.argv;
const jar=new CookieJar();
if(vid) jar.setCookieSync(`_pxvid=${vid}; Path=/`,'https://iframe.hsprotect.net');
const vc=new VirtualConsole();
vc.on('jsdomError',e=>{if(!e.message.includes('getContext'))console.error('JSDOMERR',e.message.slice(0,200))});
const dom=new JSDOM('<!DOCTYPE html><html><head></head><body><div id="px-captcha" tabindex="0"></div></body></html>',{
 url:iframeUrl, runScripts:'dangerously', resources:'usable', pretendToBeVisual:true, cookieJar:jar, virtualConsole:vc,
 beforeParse(w){
  w._pxAppId=APP_ID; w._pxUuid=uuid; w._pxVid=vid;
  w._pxParam1=new URL(iframeUrl).searchParams.get('session_id');
  w.MessageChannel=class{constructor(){this.port1={onmessage:null};this.port2={postMessage:(m)=>setTimeout(()=>{if(this.port1.onmessage)this.port1.onmessage({data:m})},0)}}};
  Object.defineProperty(w.Navigator.prototype,'sendBeacon',{value:function(u,d){console.error('BEACON',u,String(d).slice(0,50));return true},configurable:true});
  w.HTMLCanvasElement.prototype.getContext=function(){return {fillRect(){},fillText(){},arc(){},beginPath(){},closePath(){},fill(){},stroke(){},moveTo(){},lineTo(){},getImageData(){return {data:new Uint8ClampedArray(16)}},measureText(){return {width:10}},save(){},restore(){},translate(){},scale(){},rotate(){},createLinearGradient(){return {addColorStop(){}}}}};
  w.requestAnimationFrame=cb=>setTimeout(()=>cb(Date.now()),16); w.cancelAnimationFrame=id=>clearTimeout(id);
  w.addEventListener('message',e=>console.error('MSG',typeof e.data==='string'?e.data.slice(0,120):JSON.stringify(e.data).slice(0,120)));
 }
});
const w=dom.window;
const openO=w.XMLHttpRequest.prototype.open, sendO=w.XMLHttpRequest.prototype.send;
w.XMLHttpRequest.prototype.open=function(m,u,...r){this._u=u;this._m=m;return openO.call(this,m,u,...r)};
w.XMLHttpRequest.prototype.send=function(b){console.error('XHR',this._m,this._u,String(b||'').slice(0,80));return sendO.call(this,b)};
const s=w.document.createElement('script');
s.src=`https://captcha.hsprotect.net/${APP_ID}/captcha.js?a=c&m=0&u=${uuid}&v=${vid}`;
s.onload=()=>console.error('captcha.js loaded'); s.onerror=()=>console.error('captcha.js ERR');
w.document.head.appendChild(s);
setTimeout(()=>{
  console.error('HTML:', w.document.body.innerHTML.slice(0,800));
  console.error('CK:', jar.getCookieStringSync('https://iframe.hsprotect.net').slice(0,100));
  process.exit(0);
},9000);
