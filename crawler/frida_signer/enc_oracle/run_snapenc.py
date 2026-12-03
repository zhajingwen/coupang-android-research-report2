import frida, subprocess, time, json, sys, secrets
SERIAL="emulator-5554"; PKG="com.coupang.mobile"
JS="/private/tmp/claude-501/-Users-test-Downloads-coupang-research/4f045b6a-1bb3-48eb-8756-98604bf42c4e/scratchpad/fridaproj/snap_enc.compiled.js"
OUT="/private/tmp/claude-501/-Users-test-Downloads-coupang-research/4f045b6a-1bb3-48eb-8756-98604bf42c4e/scratchpad/encemu/snapenc.json"
def distinct(w):
    o=[];p=None
    for s in w:
        st=s.split('|')[1]
        if st!=p: o.append(st);p=st
    return o
subprocess.run(["adb","-s",SERIAL,"shell","am","force-stop",PKG]); time.sleep(1)
dev=frida.get_device(SERIAL); pid=dev.spawn([PKG]); s=dev.attach(pid)
sc=s.create_script(open(JS).read()); sc.on("message", lambda m,d: None)
sc.load(); dev.resume(pid); time.sleep(9)
c1=sc.exports_sync.sign("/v3/ablist","0",None); addr=c1.get("buf_f8_addr")
runs=[]
for i in range(3):
    inj=secrets.token_hex(32)
    c=sc.exports_sync.sign("/v3/ablist",addr,inj)
    wst=c.get("wst") or []
    ds=distinct(wst)
    rec={"in":c.get("input_used"),"encout":ds[-1] if ds else None,"n":len(ds)}
    if i==0: rec["enc_entry"]=c.get("enc_entry"); rec["dev_states"]=ds
    runs.append(rec)
    print(i,"in",rec["in"],"encout",rec["encout"],"ndist",rec["n"],"ctx" if i==0 else "")
json.dump(runs, open(OUT,"w")); print("saved",OUT)
