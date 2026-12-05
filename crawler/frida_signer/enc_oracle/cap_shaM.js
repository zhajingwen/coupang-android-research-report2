import Java from 'frida-java-bridge';
// Capture the REAL M for a signing: the input to the SHA-256 core (vaddr 0x165e78,
// sig sha256(x0=msg, x1=len, x2=out)). The len=70 call's input IS M and its output
// is s1. Also grabs the token (r.b()) and the app's own arg1 `partial` string
// (DeviceSecuritySdk.s) so the offline rebuild can be diffed layer-by-layer.
function hx(p, n) { try { var u = new Uint8Array(p.readByteArray(n)), s = ''; for (var i = 0; i < u.length; i++) s += ('0' + u[i].toString(16)).slice(-2); return s; } catch (e) { return null; } }
var SHA = 0x165e78, FIRSTXF = 0x15e834, CALLOFF = 0x127d28;
var base = null, sigActive = false, cap = null, CAP_S = null;
function poll() { var l = Process.findModuleByName('libcdssdk.so'); if (l) { base = l.base; arm(); } else setTimeout(poll, 150); }
function arm() {
  Interceptor.attach(base.add(SHA), {
    onEnter: function (a) { if (!sigActive) return; this.ip = a[0]; this.len = a[1].toInt32(); this.op = a[2]; this.minp = hx(a[0], Math.min(a[1].toInt32(), 96)); },
    onLeave: function (r) { if (!sigActive || this.op === undefined) return; cap.sha.push({ len: this.len, inp: this.minp, out: hx(this.op, 32) }); }
  });
  // enc_A buffer at the first micro-op entry (pre-round-0). x0-0x20 == buffer base.
  Interceptor.attach(base.add(FIRSTXF), {
    onEnter: function (a) { if (!sigActive) return; var x0 = this.context.x0; if (cap.A_in === undefined) { cap.A_in = hx(x0, 32); cap.SB = x0.sub(0x20); } else if (cap.B_in === undefined && cap.SB && !x0.equals(cap.SB.add(0x20))) { cap.B_in = hx(x0, 32); } }
  });
  send({ k: 'armed', base: base.toString() });
}
Java.perform(function () {
  var D = Java.use('com.coupang.mobile.device.security.sdk.DeviceSecuritySdk');
  D.s.overload('java.lang.String', 'java.lang.String', 'long', 'boolean', 'java.lang.String')
    .implementation = function (headers, partial, ts, open, ver) {
      var out = this.s(headers, partial, ts, open, ver);
      if (partial && ('' + partial) !== 'null') CAP_S = { headers: '' + headers, partial: '' + partial, ts: '' + ts, ver: '' + ver };
      return out;
    };
  var Impl = Java.use('com.coupang.mobile.signature.SignatureGeneratorImpl');
  try { Java.use('com.coupang.mobile.signature.SignatureNativeLoader').$new().g(); } catch (e) { }
  rpc.exports.cap = function (path) {
    return new Promise(function (resolve) {
      Java.perform(function () {
        try {
          sigActive = true; cap = { sha: [] }; CAP_S = null;
          var g = Impl.$new(); var r = g.signData(path, "9.5.1", "com.coupang.mobile", true, "1.1.0");
          cap.code = r.a(); cap.xcps = '' + r.b(); sigActive = false;
          cap.cap_s = CAP_S; resolve(cap);
        } catch (e) { sigActive = false; resolve({ err: '' + e, stack: e.stack }); }
      });
    });
  };
  poll();
});
