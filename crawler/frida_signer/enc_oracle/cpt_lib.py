import frida,subprocess,time
SERIAL="emulator-5554";PKG="com.coupang.mobile"
def adb(*a):return subprocess.run(["adb","-s",SERIAL,"shell"]+list(a),capture_output=True,text=True).stdout
class T:
    def __init__(s):
        s.dev=frida.get_device(SERIAL); s._spawn()
    def _spawn(s):
        adb("am","force-stop",PKG);time.sleep(1)
        s.pid=s.dev.spawn([PKG]);s.ss=s.dev.attach(s.pid)
        s.sc=s.ss.create_script(open("cpt.compiled.js").read());s.sc.on("message",lambda m,d:None);s.sc.load();s.dev.resume(s.pid);time.sleep(9)
        c=s.sc.exports_sync.sign("/v3/ablist","0",None);s.addr=c.get('buf_f8_addr') or c.get('buf_f8_addr')
        # learn addr via a real read
        if not s.addr:
            # fallback: read from a plain inject-less run
            pass
    def trace(s,hexin):
        for t in range(2):
            try: return s.sc.exports_sync.sign("/v3/ablist",s.addr,hexin)
            except Exception: s._spawn()
        return {"err":"fail"}
