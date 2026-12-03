import Java from 'frida-java-bridge';
function hx(p,n){ try{var u=new Uint8Array(p.readByteArray(n)),s='';for(var i=0;i<u.length;i++)s+=('0'+u[i].toString(16)).slice(-2);return s;}catch(e){return null;} }
var FIRSTXF=0x15e834, base=null, sigActive=false, hits=[];
function poll(){ var l=Process.findModuleByName('libcdssdk.so'); if(l){base=l.base;arm();} else setTimeout(poll,150);}
function arm(){ Interceptor.attach(base.add(FIRSTXF),{ onEnter:function(a){ if(!sigActive) return;
  if(hits.length<12) hits.push({x0:this.context.x0.toString(), x1:this.context.x1.toUInt32(), x2:this.context.x2.toUInt32(), buf:hx(this.context.x0,32)}); }}); send({k:'armed'}); }
Java.perform(function(){
  var Impl=Java.use('com.coupang.mobile.signature.SignatureGeneratorImpl');
  try{ Java.use('com.coupang.mobile.signature.SignatureNativeLoader').$new().g(); }catch(e){}
  rpc.exports.sign=function(path){ return new Promise(function(resolve){ Java.perform(function(){
    try{ sigActive=true; hits=[]; var g=Impl.$new(); var r=g.signData(path,"9.5.1","com.coupang.mobile",true,"1.1.0");
      sigActive=false; resolve({xcps:''+r.b(), hits:hits});
    }catch(e){ sigActive=false; resolve({err:''+e}); } });});};
  poll();
});
