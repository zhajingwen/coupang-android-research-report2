import frida, subprocess, time, json, sys, secrets
SERIAL="emulator-5554"; PKG="com.coupang.mobile"
JS="/private/tmp/claude-501/-Users-test-Downloads-coupang-research/4f045b6a-1bb3-48eb-8756-98604bf42c4e/scratchpad/fridaproj/snap3c.compiled.js"
OUT="/private/tmp/claude-501/-Users-test-Downloads-coupang-research/4f045b6a-1bb3-48eb-8756-98604bf42c4e/scratchpad/encemu/snapN.json"
N=int(sys.argv[1]) if len(sys.argv)>1 else 10
subprocess.run(["adb","-s",SERIAL,"shell","am","force-stop",PKG]); time.sleep(1)
dev=frida.get_device(SERIAL); pid=dev.spawn([PKG]); s=dev.attach(pid)
sc=s.create_script(open(JS).read()); sc.on("message", lambda m,d: None)
sc.load(); dev.resume(pid); time.sleep(9)
c1=sc.exports_sync.sign("/v3/ablist","0",None); addr=c1.get("buf_f8_addr")
out=[]
for i in range(N):
    inj=secrets.token_hex(32)
    c=sc.exports_sync.sign("/v3/ablist",addr,inj)
    s3=c.get("snap3")
    if not s3: continue
    # idxarr from sp_a8 pointer bytes (word array)
    idxb=s3['ptrs'].get('sp_a8',{}).get('bytes')
    out.append({"in":c.get("input_used"),"idxraw":idxb,"buf":s3.get('buf')})
    print(i,"in",c.get("input_used"),"ok")
json.dump(out, open(OUT,"w")); print("saved",len(out),OUT)
