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

    // Hook every X509TrustManager.checkServerTrusted (covers app custom TMs too)
    safe('X509TrustManager hook', function () {
        var overloads = [
            ['checkServerTrusted', '(Ljava/security/cert/X509Certificate;[Ljava/lang/String;)V'],
            ['checkClientTrusted', '(Ljava/security/cert/X509Certificate;[Ljava/lang/String;)V']
        ];
        overloads.forEach(function (o) {
            X509TrustManager[o[0]].overload(o[1]).implementation = function () {
                return undefined;
            };
        });
    });

    // Extended variants: (chain, authType, Socket) and (chain, authType, SSLEngine)
    safe('X509ExtendedTrustManager hook', function () {
        var sigs = [
            ['checkServerTrusted', '([Ljava/security/cert/X509Certificate;Ljava/lang/String;Ljava/net/Socket;)V'],
            ['checkServerTrusted', '([Ljava/security/cert/X509Certificate;Ljava/lang/String;Ljavax/net/ssl/SSLEngine;)V'],
            ['checkClientTrusted', '([Ljava/security/cert/X509Certificate;Ljava/lang/String;Ljava/net/Socket;)V'],
            ['checkClientTrusted', '([Ljava/security/cert/X509Certificate;Ljava/lang/String;Ljavax/net/ssl/SSLEngine;)V']
        ];
        sigs.forEach(function (s) {
            var ov = X509ExtendedTrustManager[s[0]].overload(s[1]);
            ov.implementation = function () {
                return undefined;
            };
        });
    });

    // Force SSLContext.init to always use our trust-all manager
    safe('SSLContext.init hook', function () {
        if (!TrustAll) return;
        var init1 = SSLContext.init.overload(
            '[Ljavax/net/ssl/KeyManager;', '[Ljavax/net/ssl/TrustManager;', 'Ljava/security/SecureRandom;');
        init1.implementation = function (km, tm, sr) {
            return init1.call(this, km, [TrustAll], sr);
        };
    });

    // HttpsURLConnection / HostnameVerifier
    safe('HostnameVerifier hook', function () {
        var verify = HostnameVerifier.verify.overload('Ljava/lang/String;', 'Ljavax/net/ssl/SSLSession;');
        verify.implementation = function () {
            return true;
        };
    });

    safe('HttpsURLConnection hook', function () {
        HttpsURLConnection.getDefaultHostnameVerifier.implementation = function () {
            var v = Java.registerClass({
                name: 'com.frida.ssl.AlwaysTrueVerifier_' + Date.now(),
                implements: [HostnameVerifier],
                methods: {
                    verify: function () { return true; }
                }
            });
            return v.$new();
        };
        HttpsURLConnection.setDefaultHostnameVerifier.implementation = function () {};
    });

    // ------------------------------------------------------------------
    // 2. OkHttp3 CertificatePinner
    // ------------------------------------------------------------------
    safe('OkHttp3 CertificatePinner.check(String, List)', function () {
        var Pinner = Java.use('okhttp3.CertificatePinner');
        var checkList = Pinner.check.overload('Ljava/lang/String;', 'Ljava/util/List;');
        checkList.implementation = function (host, peerCertificates) {
            log('CertificatePinner.check(List) bypassed for ' + host);
            return undefined;
        };
        try {
            var checkArr = Pinner.check.overload('Ljava/lang/String;', '[Ljava/security/cert/Certificate;');
            checkArr.implementation = function (host, peerCertificates) {
                log('CertificatePinner.check(Certificate[]) bypassed for ' + host);
                return undefined;
            };
        } catch (e) { /* newer okhttp */ }
        try {
            Pinner.pin.overload('Ljava/security/cert/Certificate;').implementation = function () {
                return 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
            };
        } catch (e) {}
    });

    // OkHttp Platform / TrustRootIndex (okhttp 3.x / 4.x variants)
    safe('OkHttp TrustRootIndex', function () {
        try {
            var TR = Java.use('okhttp3.internal.tls.TrustRootIndex');
            TR.findByIssuerAndSignature.implementation = function (cert) {
                return cert;
            };
        } catch (e) {}
    });

    // Network Security Config pinning (TrustManagerImpl)
    safe('TrustManagerImpl hook', function () {
        var TMI = Java.use('com.android.org.conscrypt.TrustManagerImpl');
        var verifyChain = TMI.verifyChain.overload(
            'Ljava/util/List;', 'Ljava/lang/String;', 'Ljava/lang/String;', 'Z');
        verifyChain.implementation = function (chain, host, clientAuth, trustAnchor) {
            return chain;
        };
        var checkServerTrusted = TMI.checkServerTrusted.overload(
            '[Ljava/security/cert/X509Certificate;', 'Ljava/lang/String;', 'Ljava/lang/String;');
        checkServerTrusted.implementation = function (chain, authType, host) {
            return chain;
        };
    });

    // ------------------------------------------------------------------
    // 3. ShopeePay / Shopee specific pinning
    // ------------------------------------------------------------------
    // 3a. ShopeePayTrustManager: public key pin check in gateway certmanager.e
    safe('ShopeePayTrustManager checkServerTrusted', function () {
        var sppTM = Java.use('com.shopeepay.network.gateway.certmanager.e');
        sppTM.checkServerTrusted.overload(
            '[Ljava/security/cert/X509Certificate;', 'Ljava/lang/String;').implementation = function () {
            log('ShopeePayTrustManager.checkServerTrusted bypassed');
            return undefined;
        };
    });

    // 3a-bis. certmanager.d (X509ExtendedTrustManager wrapper around e)
    safe('certmanager.d overloads', function () {
        var d = Java.use('com.shopeepay.network.gateway.certmanager.d');
        var sigs = [
            '[Ljava/security/cert/X509Certificate;Ljava/lang/String;',
            '[Ljava/security/cert/X509Certificate;Ljava/lang/String;Ljava/net/Socket;',
            '[Ljava/security/cert/X509Certificate;Ljava/lang/String;Ljavax/net/ssl/SSLEngine;'
        ];
        sigs.forEach(function (s) {
            try {
                var ov = d.checkServerTrusted.overload(s);
                ov.implementation = function () { return undefined; };
            } catch (e) {}
        });
    });

    // 3b. GatewayTrustManagerFactory dispatcher (certmanager.c$a)
    safe('GatewayTrustManagerFactory', function () {
        var c = Java.use('com.shopeepay.network.gateway.certmanager.c$a');
        c.checkServerTrusted.overload(
            '[Ljava/security/cert/X509Certificate;', 'Ljava/lang/String;').implementation = function () {
            log('GatewayTrustManagerFactory.checkServerTrusted bypassed');
            return undefined;
        };
    });

    // 3c. SPP SDK net CerHelper / SeabankAuthProvider pin check
    safe('CerHelper.innerCheckServerTrusted', function () {
        var CerHelper = Java.use('com.shopee.bke.biz.spp.sdk.net.CerHelper');
        CerHelper.innerCheckServerTrusted.overload(
            '[Ljava/security/cert/X509Certificate;', 'Ljava/lang/String;').implementation = function () {
            log('CerHelper.innerCheckServerTrusted bypassed');
            return undefined;
        };
    });
    safe('SeabankAuthProvider.innerCheckServerTrusted', function () {
        var S = Java.use('com.shopee.bke.biz.twoway.auth.SeabankAuthProvider');
        S.innerCheckServerTrusted.overload(
            '[Ljava/security/cert/X509Certificate;', 'Ljava/lang/String;').implementation = function () {
            log('SeabankAuthProvider.innerCheckServerTrusted bypassed');
            return undefined;
        };
    });

    // 3d. Shopee app network keymanagers (a, d)
    safe('shopee app/network/keymanagers', function () {
        ['com.shopee.app.network.keymanagers.a', 'com.shopee.app.network.keymanagers.d'].forEach(function (cn) {
            try {
                var C = Java.use(cn);
                var sigs = [
                    '([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V',
                    '([Ljava/security/cert/X509Certificate;Ljava/lang/String;Ljava/net/Socket;)V',
                    '([Ljava/security/cert/X509Certificate;Ljava/lang/String;Ljavax/net/ssl/SSLEngine;)V'
                ];
                sigs.forEach(function (s) {
                    try {
                        C.checkServerTrusted.overload(s).implementation = function () { return undefined; };
                    } catch (e) {}
                });
            } catch (e) {}
        });
    });

    // 3e. BKE composite trust managers
    safe('BKE CompositeExtendedX509TrustManager', function () {
        try {
            var C = Java.use('com.shopee.bke.lib.net.keymanagers.CompositeExtendedX509TrustManager');
            ['([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V',
             '([Ljava/security/cert/X509Certificate;Ljava/lang/String;Ljava/net/Socket;)V',
             '([Ljava/security/cert/X509Certificate;Ljava/lang/String;Ljavax/net/ssl/SSLEngine;)V'
            ].forEach(function (s) {
                try { C.checkServerTrusted.overload(s).implementation = function () { return undefined; }; } catch (e) {}
            });
        } catch (e) {}
        try {
            var I = Java.use('com.shopee.bke.lib.net.keymanagers.CompositeX509TrustManagerImpl');
            I.checkServerTrusted.overload('([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V')
                .implementation = function () { return undefined; };
        } catch (e) {}
    });

    // 3f. ShopeePay TCP TLS custom trust manager
    safe('shopeepay.tcp.tls.a', function () {
        try {
            var A = Java.use('com.shopeepay.tcp.tls.a');
            A.checkServerTrusted.overload('([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V')
                .implementation = function () { return undefined; };
        } catch (e) {}
    });

    // 3g. Huawei secure SSL
    safe('Huawei secure ssl', function () {
        try {
            var H = Java.use('com.huawei.secure.android.common.ssl.e');
            H.checkServerTrusted.overload('([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V')
                .implementation = function () { return undefined; };
        } catch (e) {}
    });

    // 3h. Remote-config flag: let SPP SDK skip SSL pin via SharedPreferences
    safe('SPP_SDK_NET_PASS_SSL_PIN pref', function () {
        // Write the flag into forbidden_zone_store if possible (best-effort; file may not exist yet)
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
        }
    });

    log('All Java SSL hooks installed');

    // ------------------------------------------------------------------
    // 4. Native (BoringSSL / libshpssdk / libshpssdk_bank) hooks
    // ------------------------------------------------------------------
    function hookNativeLib(libName) {
        var mod = Process.findModuleByName(libName);
        if (!mod) return false;
        var hooked = 0;
        // OpenSSL/BoringSSL certificate verification entry points
        ['SSL_verify_cert_chain', 'X509_verify_cert'].forEach(function (sym) {
            var addr = Module.findExportByName(libName, sym);
            if (!addr) return;
            try {
                Interceptor.attach(addr, {
                    onLeave: function (retval) {
                        // force success (1)
                        retval.replace(ptr(1));
                    }
                });
                hooked++;
            } catch (e) {}
        });
        // SSL_get_verify_result -> X509_V_OK (0)
        var verifyRes = Module.findExportByName(libName, 'SSL_get_verify_result');
        if (verifyRes) {
            try {
                Interceptor.attach(verifyRes, {
                    onLeave: function (retval) { retval.replace(ptr(0)); }
                });
                hooked++;
            } catch (e) {}
        }
        if (hooked > 0) log('Native hooks installed in ' + libName + ' (' + hooked + ')');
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
                hookNativeLib(l);
            });
            if (tries >= 20) clearInterval(timer);
        }, 500);
    }
    tryNativeHooks();
});
