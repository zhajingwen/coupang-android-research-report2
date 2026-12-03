import frida, subprocess, time, json, sys, secrets
SERIAL="emulator-5554"; PKG="com.coupang.mobile"
JS="/private/tmp/claude-501/-Users-test-Downloads-coupang-research/4f045b6a-1bb3-48eb-8756-98604bf42c4e/scratchpad/fridaproj/snap3c.compiled.js"
OUT="/private/tmp/claude-501/-Users-test-Downloads-coupang-research/4f045b6a-1bb3-48eb-8756-98604bf42c4e/scratchpad/encemu/snap3.json"
subprocess.run(["adb","-s",SERIAL,"shell","am","force-stop",PKG]); time.sleep(1)
dev=frida.get_device(SERIAL); pid=dev.spawn([PKG]); s=dev.attach(pid)
sc=s.create_script(open(JS).read()); sc.on("message", lambda m,d: None)
sc.load(); dev.resume(pid); time.sleep(9)
# phase1: learn buffer addr
c1=sc.exports_sync.sign("/v3/ablist","0",None)
addr=c1.get("buf_f8_addr"); print("buf addr:",addr)
# phase2: injected run -> stalk + snapshot
inj=secrets.token_hex(32)
c=sc.exports_sync.sign("/v3/ablist",addr,inj)
if c.get("err"): print("ERR:",c["err"][:300]); sys.exit(1)
print("code=",c.get("code"), "input=",c.get("input_used"), "snap3:",bool(c.get("snap3")),"snap4:",bool(c.get("snap4")),"wst:",len(c.get("wst") or []))
json.dump(c, open(OUT,"w"))
print("saved",OUT)
s3=c.get("snap3") or {}
print("pass3 pc=",s3.get("pc")," buf=",s3.get("buf"))
