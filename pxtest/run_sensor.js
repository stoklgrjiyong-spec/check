const { JSDOM, CookieJar, VirtualConsole } = require('jsdom');
const fs = require('fs');

const APP_ID = 'PXzC5j78di';
const url = process.argv[2] || ('https://iframe.hsprotect.net/index.html?app_id='+APP_ID+'&session_id=test-session');

const jar = new CookieJar();
// preload _pxvid? the iframe html sets it via localStorage or param; we'll seed via cookie jar from python later
const html = `<!DOCTYPE html><html><head></head><body><div id="px-captcha" tabindex="0"></div></body></html>`;

const vc = new VirtualConsole();
vc.on('jsdomError', e => console.error('JSDOMERR', e.message));
vc.on('error', (...a) => console.error('ERR', ...a));

const dom = new JSDOM(html, {
  url,
  runScripts: 'dangerously',
  resources: 'usable',
  pretendToBeVisual: true,
  cookieJar: jar,
  virtualConsole: vc,
});
const w = dom.window;
w._pxAppId = APP_ID;
console.log('cookie after init:', jar.getCookieStringSync ? jar.getCookieStringSync('https://iframe.hsprotect.net') : 'n/a');
setTimeout(()=>{ console.log('still alive'); }, 3000);
