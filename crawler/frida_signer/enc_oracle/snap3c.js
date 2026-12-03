import Java from 'frida-java-bridge';
function hx(p,n){ try{var u=new Uint8Array(p.readByteArray(n)),s='';for(var i=0;i<u.length;i++)s+=('0'+u[i].toString(16)).slice(-2);return s;}catch(e){return null;} }
var CALLOFF=0x127d28, FIRSTXF=0x15e834, PASS3=0x160414, PASS4=0x162be0;
var base=null, sigActive=false, cap=null, BUF_LO=null, injHex=null, injected=false, wst=[];
function dumpctx(ctx,tag){
  var o={tag:tag, sp:ctx.sp.toString(), pc:ctx.pc.toString(), base:base.toString(), buflo:BUF_LO?BUF_LO.toString():null, regs:{}};
  for(var i=0;i<=28;i++) o.regs['x'+i]=ctx['x'+i].toString();
  o.regs.fp=ctx.fp.toString(); o.regs.lr=ctx.lr.toString();
  o.stack_lo=ctx.sp.sub(0x80).toString(); o.stack=hx(ctx.sp.sub(0x80),0x480);
  o.buf=BUF_LO?hx(BUF_LO,32):null; o.bufwide=BUF_LO?hx(BUF_LO.sub(0x20),96):null;
  o.ptrs={};
  var offs=[0x58,0x60,0xa8,0xb0,0xc8,0xd0,0xf8,0x100,0x108,0x110];
  for(var k=0;k<offs.length;k++){ try{var p=ctx.sp.add(offs[k]).readPointer(); o.ptrs['sp_'+offs[k].toString(16)]={addr:p.toString(),bytes:hx(p,128)};}catch(e){} }
  for(var r=19;r<=28;r++){ try{var pr=ctx['x'+r]; o.ptrs['x'+r]={addr:pr.toString(),bytes:hx(ptr(pr),128)};}catch(e){} }
  return o;
}
function tf(iterator){ var insn;
  while((insn=iterator.next())!==null){
    try{ var o=parseInt(insn.address.sub(base).toString(),16);
      if(o===PASS3){ iterator.putCallout(function(ctx){ if(!cap.snap3) cap.snap3=dumpctx(ctx,'pass3'); }); }
      else if(o===PASS4){ iterator.putCallout(function(ctx){ if(!cap.snap4) cap.snap4=dumpctx(ctx,'pass4'); }); }
      else if(o>=0x15e000 && o<0x164000 && insn.mnemonic.indexOf('st')===0){ var off=insn.address.sub(base).toString(); iterator.putCallout((function(of){return function(ctx){ try{if(!BUF_LO)return; if(wst.length<6000) wst.push(of+'|'+hx(BUF_LO,32)); }catch(e){} };})(off)); }
    }catch(e){}
    iterator.keep();
  }
}
function poll(){ var l=Process.findModuleByName('libcdssdk.so'); if(l){ base=l.base; arm(); } else setTimeout(poll,150); }
function arm(){
  Interceptor.attach(base.add(FIRSTXF),{
    onEnter:function(a){ if(!sigActive||injected||!BUF_LO) return;
      cap.input_used=hx(BUF_LO,32);
      if(injHex){ var arr=injHex.match(/../g).map(function(h){return parseInt(h,16);}); BUF_LO.writeByteArray(arr); cap.input_used=hx(BUF_LO,32); }
      var tid=Process.getCurrentThreadId(); Stalker.follow(tid,{transform:tf}); cap.tid=tid; injected=true;
    }
  });
  Interceptor.attach(base.add(CALLOFF),{
    onEnter:function(a){ if(!sigActive) return;
      if(cap.tid){ try{Stalker.unfollow(cap.tid);}catch(e){} }
      var pf8=this.context.sp.add(0xf8).readPointer(); cap.buf_f8_addr=pf8.toString(); cap.wst=wst;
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
        try{ BUF_LO=(buflo&&buflo!=='0')?ptr(buflo):null; injHex=ih||null; injected=false; sigActive=true; cap={}; wst=[];
          var g=Impl.$new(); var r=g.signData(path,"9.5.1","com.coupang.mobile",true,"1.1.0");
          cap.code=r.a(); sigActive=false; try{Stalker.flush();}catch(e){} resolve(cap);
        }catch(e){ sigActive=false; resolve({err:''+e}); }
      });
    });
  };
  poll();
});
