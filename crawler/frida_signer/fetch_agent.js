// In-app bridge for the Coupang app (com.coupang.mobile 9.5.1).
//
// Exports
//   sign(pathWithQuery) -> {code, xcps}      app's own native x-cp-s signer
//   fetch(url, headers)  -> {code, body}     GET via the app's OkHttp/Conscrypt stack
//   captured()           -> {app, xcps, wire} live `coupang-app` descriptor + last x-cp-s
//
// The descriptor/x-cp-s capture hooks okhttp3.Request$Builder.addHeader, i.e. it sees
// the headers the app itself puts on the wire (after its interceptors).
import Java from 'frida-java-bridge';

var client = null, RB = null;
var capturedApp = null, capturedXcps = null, wireHeaderCount = 0;

function installHeaderHook() {
  try {
    var B = Java.use('okhttp3.Request$Builder');
    var ov = B.addHeader.overload('java.lang.String', 'java.lang.String');
    ov.implementation = function (k, v) {
      try {
        var key = ('' + k).toLowerCase();
        if (key === 'coupang-app') { capturedApp = '' + v; }
        else if (key === 'x-cp-s') { capturedXcps = '' + v; }
        wireHeaderCount++;
      } catch (e) {}
      return ov.call(this, k, v);
    };
    return true;
  } catch (e) { return false; }
}

function ensure() {
  if (!client) {
    client = Java.use('okhttp3.OkHttpClient').$new();
    RB = Java.use('okhttp3.Request$Builder');
  }
}

Java.perform(function () {
  (function loop(n) { if (installHeaderHook()) return; if (n < 1200) setTimeout(function () { loop(n + 1); }, 50); })(0);
});

rpc.exports = {
  dss: function (canonical, partial, ts) {
    var out = { code: -1, err: 'not run' };
    Java.perform(function () {
      try {
        var D = Java.use('com.coupang.mobile.device.security.sdk.DeviceSecuritySdk');
        var r = D.s(canonical, partial, parseInt(ts, 10), true, "1.1.0");
        out = { s: '' + r };
      } catch (e) { out = { code: -1, err: '' + e }; }
    });
    return out;
  },
  captured: function () {
    return { app: capturedApp, xcps: capturedXcps, n: wireHeaderCount };
  },
  sign: function (pathWithQuery) {
    var out = { code: -1, err: 'not run' };
    Java.perform(function () {
      try {
        var Impl = Java.use('com.coupang.mobile.signature.SignatureGeneratorImpl');
        var g = Impl.$new();
        try { Java.use('com.coupang.mobile.signature.SignatureNativeLoader').$new().g(); } catch (e) {}
        var r = g.signData(pathWithQuery, "9.5.1", "com.coupang.mobile", true, "1.1.0");
        out = { code: r.a(), xcps: '' + r.b() };
      } catch (e) { out = { code: -1, err: '' + e }; }
    });
    return out;
  },
  fetch: function (url, headersJson) {
    var out = { code: -1, body: '', err: 'not run' };
    Java.perform(function () {
      try {
        ensure();
        var h = JSON.parse(headersJson || '{}');
        var b = RB.$new(); b.url(url); b.get();
        for (var k in h) b.addHeader(k, '' + h[k]);
        var resp = client.newCall(b.build()).execute();
        var body = '';
        try { body = '' + resp.body().string(); } catch (e) {}
        out = { code: resp.code(), body: body };
      } catch (e) { out = { code: -1, body: '', err: '' + e }; }
    });
    return out;
  }
};
