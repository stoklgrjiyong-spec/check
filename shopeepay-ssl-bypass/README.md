# ShopeePay 1.69.08 — SSL Pinning Bypass (Frida)

Frida script to bypass SSL/certificate pinning in ShopeePay (`com.shopeepay.id`, version 1.69.08, versionCode 16908, arm64-v8a).

## Contents

- `shopee_pay_ssl_bypass.js` — Frida script (Java + native hooks).

## Pinning layers identified (from base.apk dex 1–6)

1. **OkHttp3 `CertificatePinner`** — configured in `androidx.appcompat.m.h(OkHttpClient$Builder)` (Luban tracker) from `com.shopee.luban.trackerinternal.a.g`. Pins present in dex:
   - `sha256/C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=`
   - `sha256/JdFERRONSeokpPRwHKoZgZPPGO+7YwoMHGHoe1BAq3c=`
   - `sha256/K7rZOrXHknnsEhUH8nLL4MZkejquUuIvOIr6tCa0rbo=`
   - `sha256/aCdH+LpiG4fN07wpXtXKvOciocDANj0daLOJKNJ4fx4=`
2. **ShopeePayTrustManager** — `com.shopeepay.network.gateway.certmanager.e.checkServerTrusted()` pins the server **public key SHA-256 (Base64)** against `configServerPublicKeyList` from remote config. Bypass flag: SharedPreferences `forbidden_zone_store` → `SPP_SDK_NET_PASS_SSL_PIN` (boolean).
   - `certmanager.d` — `X509ExtendedTrustManager` wrapper delegating to `e`.
   - `certmanager.c$a` — `GatewayTrustManagerFactory`, per-host trust manager dispatch (`c.a` map, host matched via SAN/wildcard in `certmanager.a.c()`).
3. **Other trust managers / pin checks**
   - `com.shopee.app.network.keymanagers.a` / `d`
   - `com.shopee.bke.lib.net.keymanagers.CompositeExtendedX509TrustManager`, `CompositeX509TrustManagerImpl`
   - `com.shopee.bke.biz.spp.sdk.net.CerHelper.innerCheckServerTrusted` (flag `enable_ssl_pinning`)
   - `com.shopee.bke.biz.twoway.auth.SeabankAuthProvider.innerCheckServerTrusted` (flag `enable_ssl_pinning`)
   - `com.shopeepay.tcp.tls.a`
   - Huawei secure SSL `com.huawei.secure.android.common.ssl.e`

## What the script does

- Replaces all `X509TrustManager` / `X509ExtendedTrustManager` `checkServerTrusted` / `checkClientTrusted` (plain, `Socket`, `SSLEngine` overloads) with no-ops; `SSLContext.init` uses a trust-all manager; `HostnameVerifier` → `true`.
- Bypasses `okhttp3.CertificatePinner.check(String, List)` and `check(String, Certificate[])`; fakes `pin()`; hooks `TrustRootIndex` and Conscrypt `TrustManagerImpl`.
- Hooks all Shopee/ShopeePay/BKE trust-manager classes above, and sets `SPP_SDK_NET_PASS_SSL_PIN=true`.
- Native hooks on `libssl.so`, `libcrypto.so`, `libshpssdk.so`, `libshpssdk_bank.so`, `libnative-aurora.so`, `libshopeeaegis.so`: `SSL_verify_cert_chain` / `X509_verify_cert` → 1, `SSL_get_verify_result` → 0 (with retries for late-loaded libraries).

## Usage

```bash
# spawn
frida -U -f com.shopeepay.id -l shopee_pay_ssl_bypass.js --no-pause

# attach to running app
frida -U -n ShopeePay -l shopee_pay_ssl_bypass.js
```

Check logcat/console for `[SSL-Bypass]` lines.

## Notes

- Not tested on a physical device/emulator in the authoring environment.
- For authorized security testing / research only.
