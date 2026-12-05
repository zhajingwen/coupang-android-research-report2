import Java from 'frida-java-bridge';
// Lightweight (NO Stalker) per-round capture of enc_B's buffer, to diff device
// vs the Unicorn oracle round-by-round and find the first divergent round.
// enc_B = the enc block whose FIRSTXF x0 differs from enc_A's (x0_B = x0_A - 0x20).
function hx(p, n) { try { var u = new Uint8Array(p.readByteArray(n)), s = ''; for (var i = 0; i < u.length; i++) s += ('0' + u[i].toString(16)).slice(-2); return s; } catch (e) { return null; } }
var FIRSTXF = 0x15e834, CALLOFF = 0x127d28, SHA = 0x165e78;
var base = null, sigActive = false, cap = null;
function poll() { var l = Process.findModuleByName('libcdssdk.so'); if (l) { base = l.base; arm(); } else setTimeout(poll, 150); }
function arm() {
  Interceptor.attach(base.add(FIRSTXF), {
    onEnter: function (a) {
      if (!sigActive) return;
      var x0 = this.context.x0;
      if (cap.x0A === null) { cap.x0A = x0.toString(); cap.roundsA = [hx(x0, 32)]; cap.bufA = x0; return; }
      if (x0.toString() === cap.x0A) { cap.roundsA.push(hx(x0, 32)); return; }
      // enc_B region: x0 != x0A
      if (cap.x0B === null) { cap.x0B = x0.toString(); cap.bufB = x0; }
      if (x0.toString() === cap.x0B) cap.roundsB.push(hx(x0, 32));
    }
  });
  Interceptor.attach(base.add(SHA), {
    onEnter: function (a) { if (!sigActive) return; var len = a[1].toInt32(); if (len === 70) cap.M = hx(a[0], 70); }
  });
  send({ k: 'armed' });
}
Java.perform(function () {
  var Impl = Java.use('com.coupang.mobile.signature.SignatureGeneratorImpl');
  try { Java.use('com.coupang.mobile.signature.SignatureNativeLoader').$new().g(); } catch (e) { }
  rpc.exports.cap = function (path) {
    return new Promise(function (resolve) {
      Java.perform(function () {
        try {
          sigActive = true; cap = { x0A: null, x0B: null, roundsA: [], roundsB: [], M: null };
          var g = Impl.$new(); var r = g.signData(path, "9.5.1", "com.coupang.mobile", true, "1.1.0");
          cap.code = r.a(); cap.xcps = '' + r.b(); sigActive = false; resolve(cap);
        } catch (e) { sigActive = false; resolve({ err: '' + e }); }
      });
    });
  };
  poll();
});
