// Real-browser PX token minter (Chromium via Playwright, pure JS/Node)
// Usage: node px_browser.js <iframeUrl> <proxyUrl>
const { chromium } = require('playwright');

(async () => {
  const iframeUrl = process.argv[2];
  const proxyArg = process.argv[3];
  let proxy;
  if (proxyArg) {
    const u = new URL(proxyArg);
    proxy = { server: `${u.protocol}//${u.host}`, username: decodeURIComponent(u.username), password: decodeURIComponent(u.password) };
  }
  const browser = await chromium.launch({
    executablePath: process.env.PX_CHROME || '/root/.cache/ms-playwright/chromium-1260/chrome-linux64/chrome',
    headless: process.env.PX_HEADLESS === '1',
    args: ['--disable-blink-features=AutomationControlled'],
    proxy,
  });
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await ctx.newPage();
  await page.goto(iframeUrl);
  await page.waitForTimeout(parseInt(process.env.PX_WAIT || '7000', 10));
  const ck = {};
  for (const c of await ctx.cookies(iframeUrl)) ck[c.name] = c.value;
  console.log(JSON.stringify(ck));
  await browser.close();
})();
