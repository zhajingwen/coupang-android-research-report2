import frida,subprocess,time
SERIAL="emulator-5554";PKG="com.coupang.mobile"
def adb(*a):return subprocess.run(["adb","-s",SERIAL,"shell"]+list(a),capture_output=True,text=True).stdout
class Signer:
    def __init__(self):
        self.dev=frida.get_device(SERIAL); self._spawn()
    def _spawn(self):
        adb("am","force-stop",PKG);time.sleep(1)
        self.pid=self.dev.spawn([PKG]); self.s=self.dev.attach(self.pid)
        self.sc=self.s.create_script(open("cp.compiled.js").read()); self.sc.on("message",lambda m,d:None); self.sc.load(); self.dev.resume(self.pid); time.sleep(9)
        self.addr=None
        c=self.sc.exports_sync.sign("/v3/ablist","0",None); self.addr=c.get('buf_f8_addr')
    def enc(self, hexin, tries=2):
        for t in range(tries):
            try:
                c=self.sc.exports_sync.sign("/v3/ablist",self.addr,hexin)
                return c
            except Exception as e:
                self._spawn()
        return {"err":"respawn-failed"}
