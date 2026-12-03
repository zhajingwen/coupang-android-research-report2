import Java from 'frida-java-bridge';
function hx(p,n){ try{var u=new Uint8Array(p.readByteArray(n)),s='';for(var i=0;i<u.length;i++)s+=('0'+u[i].toString(16)).slice(-2);return s;}catch(e){return null;} }
var CALLOFF=0x127d28, FIRSTXF=0x15e834;
var base=null, sigActive=false, cap=null, BUF_LO=null, injHex=null, injected=false, wst=[];
var targetN=1, seenXF=0, useX0=false, firstX0=null;
function dumpctx(ctx){
  var o={sp:ctx.sp.toString(), pc:ctx.pc.toString(), base:base.toString(), buflo:BUF_LO?BUF_LO.toString():null, regs:{}};
  for(var i=0;i<=28;i++) o.regs['x'+i]=ctx['x'+i].toString();
  o.regs.fp=ctx.fp.toString(); o.regs.lr=ctx.lr.toString();
  var sp=ctx.sp;
  o.stack_lo=sp.sub(0x100).toString();
  o.stack=hx(sp.sub(0x100),0x1400);  // big window: prefix+tail scratch
  // Capture register-pointed memory outside the .so image and the stack window
  // (e.g. runtime schedule table at x20). Each entry: base addr -> hex of a window.
  o.ptrs={};
  var imgLo=base, imgHi=base.add(0x600000);
  var stkLo=sp.sub(0x100), stkHi=sp.add(0x1300);
  var seen={};
  for(var i=0;i<=28;i++){
    var v=ctx['x'+i];
    if(v.compare(ptr('0x1000000000'))<0 || v.compare(ptr('0x8000000000'))>0) continue;
    if(v.compare(imgLo)>=0 && v.compare(imgHi)<0) continue;      // in .so, already mapped
    if(v.compare(stkLo)>=0 && v.compare(stkHi)<0) continue;      // in captured stack
    var lo=v.sub(0x100); var pg=lo.and(ptr('0xfffffffffffff000')).toString();
    if(seen[pg]) continue; seen[pg]=1;
    var h=hx(lo,0x1000);
    if(h) o.ptrs[lo.toString()]=h;   // 0x1000-byte window starting reg-0x100
  }
  return o;
}
function tf(iterator){ var insn;
  while((insn=iterator.next())!==null){
    try{ var o=parseInt(insn.address.sub(base).toString(),16);
      if(o>=0x15e000 && o<0x164000 && insn.mnemonic.indexOf('st')===0){ var off=insn.address.sub(base).toString();
        iterator.putCallout((function(of){return function(ctx){ try{if(!BUF_LO)return; if(wst.length<8000) wst.push(of+'|'+hx(BUF_LO,32)); }catch(e){} };})(off)); }
    }catch(e){}
    iterator.keep();
  }
}
function poll(){ var l=Process.findModuleByName('libcdssdk.so'); if(l){ base=l.base; arm(); } else setTimeout(poll,150); }
function arm(){
  Interceptor.attach(base.add(FIRSTXF),{
    onEnter:function(a){ if(!sigActive||injected) return;
      // FIRSTXF is the primitive's common entry, hit once PER ROUND. enc(A) runs ~10 rounds on
      // one buffer, then enc(B) runs on a DIFFERENT buffer. So the enc-block entries are:
      //   enc_A = the very first FIRSTXF;  enc_B = the first FIRSTXF whose x0 differs from it.
      var x0=this.context.x0;
      if(firstX0===null) firstX0=x0.toString();
      if(useX0){
        if(targetN===1){ if(x0.toString()!==firstX0) return; }     // enc_A: first-buffer entry
        else { if(x0.toString()===firstX0) return; }               // enc_B: first new-buffer entry
        BUF_LO=x0;
      } else {
        seenXF++;
        if(seenXF!==targetN) return;
      }
      if(!BUF_LO) return;
      cap.input_used=hx(BUF_LO,32); cap.buflo=BUF_LO.toString();
      if(injHex){ var arr=injHex.match(/../g).map(function(h){return parseInt(h,16);}); BUF_LO.writeByteArray(arr); cap.input_used=hx(BUF_LO,32); }
      cap.enc_entry=dumpctx(this.context);
      var tid=Process.getCurrentThreadId(); Stalker.follow(tid,{transform:tf}); cap.tid=tid; injected=true;
    }
  });
  Interceptor.attach(base.add(CALLOFF),{
    onEnter:function(a){ if(!sigActive) return; if(cap.tid){ try{Stalker.unfollow(cap.tid);}catch(e){} } var pf8=this.context.sp.add(0xf8).readPointer(); cap.buf_f8_addr=pf8.toString(); cap.wst=wst; }
  });
  send({k:'armed'});
}
Java.perform(function(){
  var Impl=Java.use('com.coupang.mobile.signature.SignatureGeneratorImpl');
  try{ Java.use('com.coupang.mobile.signature.SignatureNativeLoader').$new().g(); }catch(e){}
  rpc.exports.capdata=function(){
    // Capture the runtime-initialized data segment (decrypted tables live here,
    // e.g. the round schedule at vaddr 0x354918). Returned once; input-independent.
    if(!base) return null;
    var vlo=0x34c000, len=0x6e000, out='';
    for(var off=0; off<len; off+=0x1000){
      var h=hx(base.add(vlo+off),0x1000);
      out += h ? h : '00'.repeat(0x1000);   // zero-fill unreadable pages
    }
    return { vlo:vlo, len:len, hex:out };
  };
  rpc.exports.signn=function(path, which, ih){
    // Capture/inject at the `which`-th enc entry (1=enc_A, 2=enc_B), using that block's own x0 buffer.
    return new Promise(function(resolve){
      Java.perform(function(){
        try{ BUF_LO=null; useX0=true; targetN=which||1; seenXF=0; firstX0=null; injHex=ih||null; injected=false; sigActive=true; cap={}; wst=[];
          var g=Impl.$new(); var r=g.signData(path,"9.5.1","com.coupang.mobile",true,"1.1.0");
          cap.code=r.a(); cap.xcps=''+r.b(); sigActive=false; useX0=false; try{Stalker.flush();}catch(e){} resolve(cap);
        }catch(e){ sigActive=false; useX0=false; resolve({err:''+e}); }
      });
    });
  };
  rpc.exports.sign=function(path, buflo, ih){
    return new Promise(function(resolve){
      Java.perform(function(){
        try{ BUF_LO=(buflo&&buflo!=='0')?ptr(buflo):null; useX0=false; targetN=1; seenXF=0; firstX0=null; injHex=ih||null; injected=false; sigActive=true; cap={}; wst=[];
          var g=Impl.$new(); var r=g.signData(path,"9.5.1","com.coupang.mobile",true,"1.1.0");
          cap.code=r.a(); sigActive=false; try{Stalker.flush();}catch(e){} resolve(cap);
        }catch(e){ sigActive=false; resolve({err:''+e}); }
      });
    });
  };
  poll();
});
