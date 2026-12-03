// Frida agent: capture the exact native signing I/O boundary.
// Hooks DeviceSecuritySdk.s(headers, partialToken, ts, bool, ver) -> "code|x-cp-s".
// This is where libcdssdk's native crypto adds c9/s3/s1 to the Java-built c1..c8.
// Build:  frida-compile capture_dss.js -o capture_dss.compiled.js   (needs frida-java-bridge)
//
// NOTE: captured `headers` contain live device identifiers (FCM token, device UUIDs).
// Treat the output as sensitive; do not commit raw captures.
import Java from 'frida-java-bridge';
Java.perform(function () {
  var D = Java.use('com.coupang.mobile.device.security.sdk.DeviceSecuritySdk');
  D.s.overload('java.lang.String', 'java.lang.String', 'long', 'boolean', 'java.lang.String')
   .implementation = function (headers, partial, ts, open, ver) {
      var out = this.s(headers, partial, ts, open, ver);
      // partial == null for PRE_LOAD init calls; real signings carry c1..c8
      if (partial && ('' + partial) !== 'null') {
        send({ k: 'DSS', headers: '' + headers, partial: '' + partial, ts: '' + ts,
               ver: '' + ver, out: '' + out });
      }
      return out;
   };
  send({ k: 'ready' });
});
