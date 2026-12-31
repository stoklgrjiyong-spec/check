/*
 * ShopeePay 1.69.08 (com.shopeepay.id, vc=16908) - SSL Pinning Bypass (Frida)
 *
 * Findings from base.apk (dex 1-6):
 *  - OkHttp3 CertificatePinner used by androidx.appcompat.m.h() (Luban tracker) and Shopee SDKs
 *    (CertificatePinner.check(String, List) / check(String, Certificate[]))
 *  - com.shopeepay.network.gateway.certmanager.e.checkServerTrusted (ShopeePayTrustManager):
 *    public-key SHA-256 pinning against remote config (configServerPublicKeyList);
 *    bypass flag SharedPreferences "forbidden_zone_store" -> "SPP_SDK_NET_PASS_SSL_PIN" = true
 *  - certmanager.c$a (GatewayTrustManagerFactory) dispatch trust manager per host
 *  - certmanager.d (X509ExtendedTrustManager wrapper around e)
 *  - com.shopee.app.network.keymanagers.a / d (Shopee app trust managers)
 *  - com.shopee.bke.lib.net.keymanagers.CompositeExtendedX509TrustManager / CompositeX509TrustManagerImpl
 *  - com.shopee.bke.biz.spp.sdk.net.CerHelper.innerCheckServerTrusted
 *  - com.shopee.bke.biz.twoway.auth.SeabankAuthProvider.innerCheckServerTrusted
 *  - com.shopeepay.tcp.tls.a (custom trust manager)
 *  - Huawei secure android common ssl (com.huawei.secure.android.common.ssl.e)
 *
 * Works with Frida 16 and 17+ (uses Java type names with dots, module-scoped
 * findExportByName, and avoids removed global Module.findExportByName).
 *
 * Usage:
 *   frida -U -f com.shopeepay.id -l shopee_pay_ssl_bypass.js --no-pause
 *   (or -U -n ShopeePay for already-running app)
 */

'use strict';

function log(msg) {
    console.log('[SSL-Bypass] ' + msg);
}

function safe(name, fn) {
    try {
        fn();
    } catch (e) {
        log('skip ' + name + ': ' + e);
    }
}

Java.perform(function () {
    log('Java VM ready');

    // ------------------------------------------------------------------
    // 1. Generic all-trusting X509TrustManager + hostname verifier
    // ------------------------------------------------------------------
    var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
    var X509ExtendedTrustManager = Java.use('javax.net.ssl.X509ExtendedTrustManager');
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    var HostnameVerifier = Java.use('javax.net.ssl.HostnameVerifier');
    var HttpsURLConnection = Java.use('javax.net.ssl.HttpsURLConnection');

    // Build a permissive trust manager.
    var TrustAll = null;
    safe('TrustAll init', function () {
        var TrustAllImpl = Java.registerClass({
            name: 'com.frida.ssl.TrustAllManager',
            implements: [X509TrustManager],
            methods: {
                checkClientTrusted: function (chain, authType) {},
                checkServerTrusted: function (chain, authType) {},
                getAcceptedIssuers: function () {
                    return Java.array('java.security.cert.X509Certificate', []);
                }
            }
        });
        TrustAll = TrustAllImpl.$new();
    });

    // Hook X509TrustManager (interface) — covers callers that go through the interface
    safe('X509TrustManager hook', function () {
        var overloads = [
            ['checkServerTrusted', ['java.security.cert.X509Certificate[]', 'java.lang.String']],
            ['checkClientTrusted', ['java.security.cert.X509Certificate[]', 'java.lang.String']]
        ];
        overloads.forEach(function (o) {
            X509TrustManager[o[0]].overload.apply(X509TrustManager[o[0]], o[1]).implementation = function () {
                return undefined;
            };
        });
    });

    // Extended variants: (chain, authType, Socket) and (chain, authType, SSLEngine)
    safe('X509ExtendedTrustManager hook', function () {
        var sigs = [
            ['checkServerTrusted', ['java.security.cert.X509Certificate[]', 'java.lang.String', 'java.net.Socket']],
            ['checkServerTrusted', ['java.security.cert.X509Certificate[]', 'java.lang.String', 'javax.net.ssl.SSLEngine']],
            ['checkClientTrusted', ['java.security.cert.X509Certificate[]', 'java.lang.String', 'java.net.Socket']],
            ['checkClientTrusted', ['java.security.cert.X509Certificate[]', 'java.lang.String', 'javax.net.ssl.SSLEngine']]
        ];
        sigs.forEach(function (s) {
            var ov = X509ExtendedTrustManager[s[0]].overload.apply(X509ExtendedTrustManager[s[0]], s[1]);
            ov.implementation = function () {
                return undefined;
            };
        });
    });

    // Force SSLContext.init to always use our trust-all manager
    safe('SSLContext.init hook', function () {
        if (!TrustAll) return;
        var init1 = SSLContext.init.overload(
            '[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom');
        init1.implementation = function (km, tm, sr) {
            return init1.call(this, km, [TrustAll], sr);
        };
    });

    // HttpsURLConnection / HostnameVerifier
    safe('HostnameVerifier hook', function () {
        var verify = HostnameVerifier.verify.overload('java.lang.String', 'javax.net.ssl.SSLSession');
        verify.implementation = function () {
            return true;
        };
    });

    safe('HttpsURLConnection hook', function () {
        var Verifier = null;
        var getter = HttpsURLConnection.getDefaultHostnameVerifier;
        getter.implementation = function () {
            if (!Verifier) {
                Verifier = Java.registerClass({
                    name: 'com.frida.ssl.AlwaysTrueVerifier',
                    implements: [HostnameVerifier],
                    methods: {
                        verify: function () { return true; }
                    }
                });
            }
            return Verifier.$new();
        };
        HttpsURLConnection.setDefaultHostnameVerifier.implementation = function () {};
    });

    // ------------------------------------------------------------------
    // 2. OkHttp3 CertificatePinner
    // ------------------------------------------------------------------
    safe('OkHttp3 CertificatePinner.check(String, List)', function () {
        var Pinner = Java.use('okhttp3.CertificatePinner');
        try {
            var checkList = Pinner.check.overload('java.lang.String', 'java.util.List');
            checkList.implementation = function (host, peerCertificates) {
                log('CertificatePinner.check(List) bypassed for ' + host);
                return undefined;
            };
        } catch (e) {
            log('CertificatePinner.check(List) not found: ' + e);
        }
        try {
            var checkArr = Pinner.check.overload('java.lang.String', 'java.security.cert.Certificate[]');
            checkArr.implementation = function (host, peerCertificates) {
                log('CertificatePinner.check(Certificate[]) bypassed for ' + host);
                return undefined;
            };
        } catch (e) { /* newer okhttp */ }
        try {
            Pinner.pin.overload('java.security.cert.Certificate').implementation = function () {
                return 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
            };
        } catch (e) {}
    });

    // OkHttp TrustRootIndex (okhttp 3.x / 4.x variants)
    safe('OkHttp TrustRootIndex', function () {
        try {
            var TR = Java.use('okhttp3.internal.tls.TrustRootIndex');
            TR.findByIssuerAndSignature.implementation = function (cert) {
                return cert;
            };
        } catch (e) {}
    });

    // Conscrypt TrustManagerImpl (network security config pinning)
    safe('TrustManagerImpl hook', function () {
        var TMI = Java.use('com.android.org.conscrypt.TrustManagerImpl');
        var verifyChain = TMI.verifyChain.overload(
            'java.util.List', 'java.util.List', 'java.lang.String', 'boolean', '[B', '[B');
        verifyChain.implementation = function (chain, ...rest) {
            return chain;
        };
        var checkServerTrusted = TMI.checkServerTrusted.overload(
            'java.security.cert.X509Certificate[]', 'java.lang.String', 'java.lang.String');
        checkServerTrusted.implementation = function (chain, authType, host) {
            return chain;
        };
    });

    // ------------------------------------------------------------------
    // 3. ShopeePay / Shopee specific pinning
    // ------------------------------------------------------------------
    var TM_CHAIN = 'java.security.cert.X509Certificate[]';
    var TM_AUTH = 'java.lang.String';

    function hookTM(className, methodName, argList) {
        try {
            var C = Java.use(className);
            var fn = C[methodName];
            if (!fn) return false;
            var ov = fn.overload.apply(fn, argList);
            ov.implementation = function () {
                log(className + '.' + methodName + ' bypassed');
                return undefined;
            };
            return true;
        } catch (e) {
            return false;
        }
    }

    // 3a. ShopeePayTrustManager: public key pin check in gateway certmanager.e
    safe('ShopeePayTrustManager checkServerTrusted', function () {
        hookTM('com.shopeepay.network.gateway.certmanager.e', 'checkServerTrusted', [TM_CHAIN, TM_AUTH]);
    });

    // 3a-bis. certmanager.d (X509ExtendedTrustManager wrapper around e)
    safe('certmanager.d overloads', function () {
        hookTM('com.shopeepay.network.gateway.certmanager.d', 'checkServerTrusted', [TM_CHAIN, TM_AUTH]);
        hookTM('com.shopeepay.network.gateway.certmanager.d', 'checkServerTrusted', [TM_CHAIN, TM_AUTH, 'java.net.Socket']);
        hookTM('com.shopeepay.network.gateway.certmanager.d', 'checkServerTrusted', [TM_CHAIN, TM_AUTH, 'javax.net.ssl.SSLEngine']);
    });

    // 3b. GatewayTrustManagerFactory dispatcher (certmanager.c$a)
    safe('GatewayTrustManagerFactory', function () {
        hookTM('com.shopeepay.network.gateway.certmanager.c$a', 'checkServerTrusted', [TM_CHAIN, TM_AUTH]);
    });

    // 3c. SPP SDK net CerHelper / SeabankAuthProvider pin check
    safe('CerHelper.innerCheckServerTrusted', function () {
        hookTM('com.shopee.bke.biz.spp.sdk.net.CerHelper', 'innerCheckServerTrusted', [TM_CHAIN, TM_AUTH]);
    });
    safe('SeabankAuthProvider.innerCheckServerTrusted', function () {
        hookTM('com.shopee.bke.biz.twoway.auth.SeabankAuthProvider', 'innerCheckServerTrusted', [TM_CHAIN, TM_AUTH]);
    });

    // 3d. Shopee app network keymanagers (a, d)
    safe('shopee app/network/keymanagers', function () {
        ['com.shopee.app.network.keymanagers.a', 'com.shopee.app.network.keymanagers.d'].forEach(function (cn) {
            hookTM(cn, 'checkServerTrusted', [TM_CHAIN, TM_AUTH]);
            hookTM(cn, 'checkServerTrusted', [TM_CHAIN, TM_AUTH, 'java.net.Socket']);
            hookTM(cn, 'checkServerTrusted', [TM_CHAIN, TM_AUTH, 'javax.net.ssl.SSLEngine']);
        });
    });

    // 3e. BKE composite trust managers
    safe('BKE CompositeExtendedX509TrustManager', function () {
        hookTM('com.shopee.bke.lib.net.keymanagers.CompositeExtendedX509TrustManager', 'checkServerTrusted', [TM_CHAIN, TM_AUTH]);
        hookTM('com.shopee.bke.lib.net.keymanagers.CompositeExtendedX509TrustManager', 'checkServerTrusted', [TM_CHAIN, TM_AUTH, 'java.net.Socket']);
        hookTM('com.shopee.bke.lib.net.keymanagers.CompositeExtendedX509TrustManager', 'checkServerTrusted', [TM_CHAIN, TM_AUTH, 'javax.net.ssl.SSLEngine']);
        hookTM('com.shopee.bke.lib.net.keymanagers.CompositeX509TrustManagerImpl', 'checkServerTrusted', [TM_CHAIN, TM_AUTH]);
    });

    // 3f. ShopeePay TCP TLS custom trust manager
    safe('shopeepay.tcp.tls.a', function () {
        hookTM('com.shopeepay.tcp.tls.a', 'checkServerTrusted', [TM_CHAIN, TM_AUTH]);
    });

    // 3g. Huawei secure SSL
    safe('Huawei secure ssl', function () {
        hookTM('com.huawei.secure.android.common.ssl.e', 'checkServerTrusted', [TM_CHAIN, TM_AUTH]);
    });

    // 3h. Remote-config flag: let SPP SDK skip SSL pin via SharedPreferences
    safe('SPP_SDK_NET_PASS_SSL_PIN pref', function () {
        var context = null;
        try {
            var ActivityThread = Java.use('android.app.ActivityThread');
            context = ActivityThread.currentApplication();
        } catch (e) {}
        if (context) {
            var app = context.getApplicationContext();
            var sp = app.getSharedPreferences('forbidden_zone_store', 0);
            var editor = sp.edit();
            editor.putBoolean('SPP_SDK_NET_PASS_SSL_PIN', true);
            editor.apply();
            log('Set forbidden_zone_store/SPP_SDK_NET_PASS_SSL_PIN = true');
        } else {
            log('Context not ready; SPP_SDK_NET_PASS_SSL_PIN not set (certmanager.e hook covers it)');
        }
    });

    log('All Java SSL hooks installed');

    // ------------------------------------------------------------------
    // 4. Native (BoringSSL / libshpssdk / libshpssdk_bank) hooks
    // ------------------------------------------------------------------
    var hookedModules = {};

    // Frida 17 removed Module.findExportByName(name, sym); use module-scoped API
    // when available, fall back to the legacy static API on Frida 16.
    function findExport(modName, mod, sym) {
        try {
            if (mod && typeof mod.findExportByName === 'function') {
                var a = mod.findExportByName(sym);
                if (a) return a;
            }
        } catch (e) {}
        try {
            if (typeof Module.findExportByName === 'function') {
                return Module.findExportByName(modName, sym);
            }
        } catch (e) {}
        return null;
    }

    function hookNativeLib(libName) {
        if (hookedModules[libName]) return false;
        var mod = null;
        try {
            mod = Process.findModuleByName(libName);
        } catch (e) {
            mod = null;
        }
        if (!mod) return false;

        var hooked = 0;

        // OpenSSL/BoringSSL certificate verification entry points -> success (1)
        ['SSL_verify_cert_chain', 'X509_verify_cert'].forEach(function (sym) {
            var addr = findExport(libName, mod, sym);
            if (!addr) return;
            try {
                Interceptor.attach(addr, {
                    onLeave: function (retval) {
                        retval.replace(ptr(1));
                    }
                });
                hooked++;
            } catch (e) {}
        });

        // SSL_get_verify_result -> X509_V_OK (0)
        var verifyRes = findExport(libName, mod, 'SSL_get_verify_result');
        if (verifyRes) {
            try {
                Interceptor.attach(verifyRes, {
                    onLeave: function (retval) {
                        retval.replace(ptr(0));
                    }
                });
                hooked++;
            } catch (e) {}
        }

        if (hooked > 0) {
            hookedModules[libName] = true;
            log('Native hooks installed in ' + libName + ' (' + hooked + ')');
        }
        return hooked > 0;
    }

    function tryNativeHooks() {
        var libs = [
            'libssl.so', 'libcrypto.so', 'libshpssdk.so', 'libshpssdk_bank.so',
            'libnative-aurora.so', 'libshopeeaegis.so'
        ];
        // libshpssdk may be loaded later (dlopen) — retry a few times
        var tries = 0;
        var timer = setInterval(function () {
            tries++;
            libs.forEach(function (l) {
                try {
                    hookNativeLib(l);
                } catch (e) {}
            });
            if (tries >= 20) clearInterval(timer);
        }, 500);
    }
    tryNativeHooks();
});
