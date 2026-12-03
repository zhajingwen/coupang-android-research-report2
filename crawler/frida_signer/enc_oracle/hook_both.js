import Java from 'frida-java-bridge';
function hx(p,n){ try{var u=new Uint8Array(p.readByteArray(n)),s='';for(var i=0;i<u.length;i++)s+=('0'+u[i].toString(16)).slice(-2);return s;}catch(e){return null;} }
var FIRSTXF=0x15e834, CALLOFF=0x127d28;
var base=null, sigActive=false, started=false, SB=null, wst=[], tid=null, A_in=null,B_in=null, firstX0=null;
function tf(iterator){ var insn;
  while((insn=iterator.next())!==null){
    try{ var o=parseInt(insn.address.sub(base).toString(),16);
      if(o>=0x15e000 && o<0x164000 && insn.mnemonic.indexOf('st')===0){
        iterator.putCallout(function(ctx){ try{ if(!SB)return; var h=hx(SB,64); if(wst.length<9000 && (wst.length===0||wst[wst.length-1]!==h)) wst.push(h);}catch(e){} }); }
    }catch(e){} iterator.keep();
  }
}
function poll(){ var l=Process.findModuleByName('libcdssdk.so'); if(l){base=l.base;arm();} else setTimeout(poll,150);}
function arm(){
  Interceptor.attach(base.add(FIRSTXF),{ onEnter:function(a){ if(!sigActive) return;
    var x0=this.context.x0;
    if(firstX0===null){ firstX0=x0.toString(); A_in=hx(x0,32); SB=x0.sub(0x20); wst=[]; tid=Process.getCurrentThreadId(); Stalker.follow(tid,{transform:tf}); started=true; }
    else if(x0.toString()!==firstX0 && B_in===null){ B_in=hx(x0,32); }
  }});
  Interceptor.attach(base.add(CALLOFF),{ onEnter:function(a){ if(!sigActive||!started) return; try{Stalker.unfollow(tid);}catch(e){} try{ var pf8=this.context.sp.add(0xf8).readPointer(); globalThis.__M=hx(pf8,96);}catch(e){} }});
  send({k:'armed'});
}
Java.perform(function(){
  var Impl=Java.use('com.coupang.mobile.signature.SignatureGeneratorImpl');
  try{ Java.use('com.coupang.mobile.signature.SignatureNativeLoader').$new().g(); }catch(e){}
  rpc.exports.sign=function(path){ return new Promise(function(resolve){ Java.perform(function(){
    try{ sigActive=true; started=false; firstX0=null; A_in=B_in=null; SB=null; wst=[];
      var g=Impl.$new(); var r=g.signData(path,"9.5.1","com.coupang.mobile",true,"1.1.0");
      sigActive=false; try{Stalker.flush();}catch(e){}
      resolve({xcps:''+r.b(), A_in:A_in, B_in:B_in, wst:wst, M:globalThis.__M});
    }catch(e){ sigActive=false; resolve({err:''+e}); } });});};
  poll();
});
