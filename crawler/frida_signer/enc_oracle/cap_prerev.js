import Java from 'frida-java-bridge';
// Capture enc_B's buffer right BEFORE the in-place reversal (pc 0x16191c, the
// store just before the 0x1619xx reversal) and the final encB (SHA core len=70),
// to localize whether the oracle diverges in the round-9 body (pre-reversal) or in
// the reversal itself.
function hx(p, n) { try { var u = new Uint8Array(p.readByteArray(n)), s = ''; for (var i = 0; i < u.length; i++) s += ('0' + u[i].toString(16)).slice(-2); return s; } catch (e) { return null; } }
var FIRSTXF = 0x15e834, SHA = 0x165e78, PREREV = 0x16191c, REVENTRY = 0x161930;
var base = null, sigActive = false, cap = null;
function poll() { var l = Process.findModuleByName('libcdssdk.so'); if (l) { base = l.base; arm(); } else setTimeout(poll, 150); }
function arm() {
  Interceptor.attach(base.add(FIRSTXF), {
    onEnter: function (a) {
      if (!sigActive) return;
      var x0 = this.context.x0;
      if (cap.x0A === null) { cap.x0A = x0.toString(); return; }
      if (x0.toString() !== cap.x0A && cap.x0B === null) { cap.x0B = x0.toString(); cap.bufB = x0; }
    }
  });
  // reversal function entry: capture buffer arg, length, full GP register file, and a
  // stack window (sp-0x40 .. sp+0x100), to diff device entry-state vs the Unicorn oracle.
  Interceptor.attach(base.add(REVENTRY), {
    onEnter: function (a) {
      if (!sigActive) return;
      var c = this.context, x0 = c.x0, w1 = c.x1.toInt32();
      var regs = {};
      for (var i = 0; i <= 28; i++) regs['x' + i] = c['x' + i].toString();
      regs.fp = c.fp.toString(); regs.lr = c.lr.toString(); regs.sp = c.sp.toString();
      var sp = c.sp;
      var stk = hx(sp.sub(0x40), 0x140);          // sp-0x40 .. sp+0x100
      cap.rev = cap.rev || [];
      var nbr = hx(x0.sub(0x80), 0xC0);           // buflo-0x80 .. buflo+0x40 (buffer neighborhood)
      cap.rev.push({ x0: x0.toString(), w1: w1, buf: hx(x0, 40),
                     isB: cap.bufB ? x0.equals(cap.bufB) : null,
                     regs: regs, sp: sp.toString(), stk: stk, nbr: nbr });
    }
  });
  Interceptor.attach(base.add(SHA), {
    onEnter: function (a) { if (!sigActive) return; if (a[1].toInt32() === 70) cap.M = hx(a[0], 70); }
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
          sigActive = true; cap = { x0A: null, x0B: null, M: null, rev: [] };
          var g = Impl.$new(); var r = g.signData(path, "9.5.1", "com.coupang.mobile", true, "1.1.0");
          cap.code = r.a(); cap.xcps = '' + r.b(); sigActive = false; resolve(cap);
        } catch (e) { sigActive = false; resolve({ err: '' + e }); }
      });
    });
  };
  poll();
});
