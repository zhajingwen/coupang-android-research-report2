import Java from 'frida-java-bridge';
function hx(p,n){ try{var u=new Uint8Array(p.readByteArray(n)),s='';for(var i=0;i<u.length;i++)s+=('0'+u[i].toString(16)).slice(-2);return s;}catch(e){return null;} }
var PRIM=0x15e830;
var base=null, sigActive=false, injHex=null, injected=false, calls=[], buf0=null;
function poll(){ var l=Process.findModuleByName('libcdssdk.so'); if(l){ base=l.base; arm(); } else setTimeout(poll,150); }
function arm(){
  Interceptor.attach(base.add(PRIM),{
    onEnter:function(a){
      if(!sigActive) return;
      var c=this.context;
      var x0=c.x0, x1=c.x1.toUInt32(), x2=c.x2.toUInt32(), x20=c.x20, sp=c.sp;
      if(!injected){ buf0=x0; if(injHex){ var arr=injHex.match(/../g).map(function(h){return parseInt(h,16);}); x0.writeByteArray(arr);} injected=true; }
      if(calls.length<16){
        var idx=null; try{ idx=sp.add(0x108).readU64(); idx=idx.toNumber?idx.toNumber():Number(idx);}catch(e){}
        calls.push({n:calls.length,x2:x2,buf:hx(x0,8),
          x20:x20.toString(), x20off:x20.sub(base).toString(),
          tbl:hx(x20,32),           // schedule table bytes at x20
          idx:idx,
          atidx:(idx!=null)?hx(x20.add(idx),4):null});
      }
    }
  });
  send({k:'armed'});
}
Java.perform(function(){
  var Impl=Java.use('com.coupang.mobile.signature.SignatureGeneratorImpl');
  try{ Java.use('com.coupang.mobile.signature.SignatureNativeLoader').$new().g(); }catch(e){}
  rpc.exports.sign=function(ih){
    return new Promise(function(resolve){
      Java.perform(function(){
        try{ injHex=ih||null; injected=false; sigActive=true; calls=[];
          var g=Impl.$new(); var r=g.signData("/v3/ablist","9.5.1","com.coupang.mobile",true,"1.1.0");
          sigActive=false; resolve({code:r.a(), calls:calls, base:base.toString()});
        }catch(e){ sigActive=false; resolve({err:''+e}); }
      });
    });
  };
  poll();
});
