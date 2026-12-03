import Java from 'frida-java-bridge';
function hx(p,n){ try{var u=new Uint8Array(p.readByteArray(n)),s='';for(var i=0;i<u.length;i++)s+=('0'+u[i].toString(16)).slice(-2);return s;}catch(e){return null;} }
var CALLOFF=0x127d28, FIRSTXF=0x15e834;
var base=null, sigActive=false, cap=null, BUF_LO=null, injHex=null, injected=false;
var lastState=null, states=[];
function snapCallout(addr){
  var m=Process.findModuleByAddress(addr); var pcd=m?(m.name+'+'+addr.sub(m.base).toString()):addr.toString();
  return function(ctx){ try{ if(!BUF_LO)return; var cur=hx(BUF_LO,32); if(cur!==lastState){ states.push({pc:pcd,st:cur}); lastState=cur; } }catch(e){} };
}
function tf(iterator){ var insn;
  while((insn=iterator.next())!==null){
    try{ var o=parseInt(insn.address.sub(base).toString(),16);
      if(o>=0x15e000 && o<0x164000 && insn.mnemonic.indexOf('st')===0){ iterator.putCallout(snapCallout(insn.address)); }
    }catch(e){}
    iterator.keep();
  }
}
function poll(){ var l=Process.findModuleByName('libcdssdk.so'); if(l){ base=l.base; arm(); } else setTimeout(poll,150); }
function arm(){
  Interceptor.attach(base.add(FIRSTXF),{
    onEnter:function(a){ if(!sigActive||injected||!BUF_LO) return;
      cap.input_real=hx(BUF_LO,32);
      if(injHex){ var arr=injHex.match(/../g).map(function(h){return parseInt(h,16);}); BUF_LO.writeByteArray(arr); }
      cap.input_used=hx(BUF_LO,32);
      var tid=Process.getCurrentThreadId(); Stalker.follow(tid,{transform:tf}); cap.tid=tid;
      injected=true;
    }
  });
  Interceptor.attach(base.add(CALLOFF),{
    onEnter:function(a){ if(!sigActive) return; var sp=this.context.sp;
      if(cap.tid){ try{Stalker.unfollow(cap.tid);}catch(e){} }
      var pf8=sp.add(0xf8).readPointer(); cap.buf_f8=hx(pf8,32); cap.buf_f8_addr=pf8.toString(); cap.states=states;
    }
  });
  send({k:'armed'});
}
Java.perform(function(){
  var Impl=Java.use('com.coupang.mobile.signature.SignatureGeneratorImpl');
  try{ Java.use('com.coupang.mobile.signature.SignatureNativeLoader').$new().g(); }catch(e){}
  rpc.exports.sign=function(path, buflo, ih){
    return new Promise(function(resolve){
      Java.perform(function(){
        try{ BUF_LO=(buflo&&buflo!=='0')?ptr(buflo):null; injHex=ih||null; injected=false; sigActive=true; cap={}; states=[]; lastState=null;
          var g=Impl.$new(); var r=g.signData(path,"9.5.1","com.coupang.mobile",true,"1.1.0");
          cap.code=r.a(); sigActive=false; Stalker.flush(); resolve(cap);
        }catch(e){ sigActive=false; resolve({err:''+e}); }
      });
    });
  };
  poll();
});
