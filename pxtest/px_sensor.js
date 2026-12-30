// PerimeterX / HUMAN sensor runner (pure HTTP, no browser)
// Usage: node px_sensor.js <iframeUrl> <appId>
// Loads client.<host>/<appId>/main.min.js in a jsdom DOM, intercepts all network via
// jsdom's built-in HTTP client, and prints the resulting cookies as JSON.
const { JSDOM, CookieJar, VirtualConsole } = require('jsdom');
const PROXY = process.env.HTTPS_PROXY || process.env.https_proxy || process.env.HTTP_PROXY;
if (PROXY) {
  const { HttpsProxyAgent } = require('https-proxy-agent');
  const agent = new HttpsProxyAgent(PROXY);
  for (const mod of ['http', 'https']) {
    const m = require(mod);
    for (const fn of ['request', 'get']) {
      const orig = m[fn];
      m[fn] = function (...args) {
        if (args.length && typeof args[0] === 'object' && args[0] !== null && typeof args[0] !== 'function') {
          args[0] = Object.assign({}, args[0], { agent });
        } else if (typeof args[0] === 'string' || args[0] instanceof URL) {
          const opts = typeof args[1] === 'object' && args[1] ? Object.assign({}, args[1], { agent }) : { agent };
          args[1] = opts;
        }
        return orig.apply(this, args);
      };
    }
  }
}

const iframeUrl = process.argv[2];
const APP_ID = process.argv[3] || 'PXzC5j78di';
const u = new URL(iframeUrl);
const sessionId = u.searchParams.get('session_id') || '';
const origin = `${u.protocol}//${u.host}`;

const jar = new CookieJar();
const vc = new VirtualConsole();
vc.on('jsdomError', e => { const m = e.message || ''; if (!m.includes('getContext')) console.error('[jsdom]', m.slice(0, 200)); });

const dom = new JSDOM('<!DOCTYPE html><html><head></head><body><div id="px-captcha" tabindex="0"></div></body></html>', {
  url: iframeUrl,
  runScripts: 'dangerously',
  resources: 'usable',
  pretendToBeVisual: true,
  cookieJar: jar,
  virtualConsole: vc,
  beforeParse(w) {
    w._pxAppId = APP_ID;
    w._pxParam1 = sessionId;
    w.MessageChannel = class {
      constructor() {
        this.port1 = { onmessage: null };
        this.port2 = { postMessage: m => setTimeout(() => { if (this.port1.onmessage) this.port1.onmessage({ data: m }); }, 0) };
      }
    };
    Object.defineProperty(w.Navigator.prototype, 'sendBeacon', {
      value: function (url, data) { return true; }, configurable: true,
    });
    w.HTMLCanvasElement.prototype.getContext = function () {
      return {
        fillRect(){}, fillText(){}, arc(){}, beginPath(){}, closePath(){}, fill(){}, stroke(){},
        moveTo(){}, lineTo(){}, getImageData(){ return { data: new Uint8ClampedArray(16) }; },
        measureText(){ return { width: 10 }; }, save(){}, restore(){}, translate(){}, scale(){}, rotate(){},
        createLinearGradient(){ return { addColorStop(){} }; }, globalAlpha: 1, fillStyle: '', font: '',
      };
    };
    w.HTMLCanvasElement.prototype.toDataURL = () => 'data:image/png;base64,AAAA';
    w.requestAnimationFrame = cb => setTimeout(() => cb(Date.now()), 16);
    w.cancelAnimationFrame = id => clearTimeout(id);
  },
});

const w = dom.window;
setTimeout(() => {
  const s = w.document.createElement('script');
  s.src = `https://client.${u.hostname.split('.').slice(-2).join('.')}/${APP_ID}/main.min.js`;
  w.document.head.appendChild(s);
}, 200);

const waitMs = parseInt(process.env.PX_WAIT || '6000', 10);
setTimeout(() => {
  const c = jar.getCookieStringSync(origin);
  const out = {};
  for (const part of c.split('; ')) { const i = part.indexOf('='); if (i > 0) out[part.slice(0, i)] = part.slice(i + 1); }
  console.log(JSON.stringify(out));
  process.exit(0);
}, waitMs);
