import Java from 'frida-java-bridge';
function hx(p,n){ try{var u=new Uint8Array(p.readByteArray(n)),s='';for(var i=0;i<u.length;i++)s+=('0'+u[i].toString(16)).slice(-2);return s;}catch(e){return null;} }
var CALLOFF=0x127d28, FIRSTXF=0x15e834, SHA=0x165e78;
var base=null, sigActive=false, cap=null, BUF_LO=null;
function poll(){ var l=Process.findModuleByName('libcdssdk.so'); if(l){ base=l.base; arm(); } else setTimeout(poll,150); }
function arm(){
  // SHA256 core: sha256(input=x0, len=x1, out=x2)
  Interceptor.attach(base.add(SHA),{
    onEnter:function(a){ if(!sigActive)return; this.ip=a[0]; this.len=a[1].toInt32(); this.op=a[2]; },
    onLeave:function(r){ if(!sigActive||this.op===undefined)return;
      cap.sha.push({len:this.len, inp:hx(this.ip, Math.min(this.len,80)), out:hx(this.op,32)});
    }
  });
  // enc input A (buf_f8) at first transform touch, no injection
  Interceptor.attach(base.add(FIRSTXF),{
    onEnter:function(a){ if(!sigActive||!BUF_LO)return; if(cap.encA===undefined) cap.encA=hx(BUF_LO,32); }
  });
  Interceptor.attach(base.add(CALLOFF),{
    onEnter:function(a){ if(!sigActive)return; var sp=this.context.sp;
      var pf8=sp.add(0xf8).readPointer(); cap.buf_f8=hx(pf8,32); }
  });
  send({k:'armed'});
}
Java.perform(function(){
  var Impl=Java.use('com.coupang.mobile.signature.SignatureGeneratorImpl');
  try{ Java.use('com.coupang.mobile.signature.SignatureNativeLoader').$new().g(); }catch(e){}
  rpc.exports.cap=function(path, buflo){
    return new Promise(function(resolve){
      Java.perform(function(){
        try{ BUF_LO=(buflo&&buflo!=='0')?ptr(buflo):null; sigActive=true; cap={sha:[]};
          var g=Impl.$new(); var r=g.signData(path,"9.5.1","com.coupang.mobile",true,"1.1.0");
          cap.code=r.a(); sigActive=false; resolve(cap);
        }catch(e){ sigActive=false; resolve({err:''+e}); }
      });
    });
  };
  poll();
});
