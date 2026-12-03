import Java from 'frida-java-bridge';
function hx(p,n){ try{var u=new Uint8Array(p.readByteArray(n)),s='';for(var i=0;i<u.length;i++)s+=('0'+u[i].toString(16)).slice(-2);return s;}catch(e){return null;} }
var FOFF=0x165e78, CALLOFF=0x127d28;
var SER_LO=0x127000, SER_HI=0x129000;
var base=null, lib=null;
var sigActive=false, following=false, callIdx=0;
var BUF_LO=null, BUF_HI=null, cap=null, hits=[], nearby=[], totalStores=0;

function regname(r){ if(!r) return null; if(r[0]==='w') return 'x'+r.slice(1); return r; }
function readreg(ctx,name){ try{ if(name==='sp')return ctx.sp; if(name==='x30'||name==='lr')return ctx.lr; if(name==='x29'||name==='fp')return ctx.fp; if(name==='xzr'||name==='wzr')return ptr(0); var v=ctx[name]; return v?v:ptr(0); }catch(e){return ptr(0);} }

function makeCallout(addr){
  var insn=Instruction.parse(addr);
  var ops=insn.operands;
  var mnem=insn.mnemonic;
  var memop=null, srcs=[];
  for(var i=0;i<ops.length;i++){ if(ops[i].type==='mem') memop=ops[i].value; else if(ops[i].type==='reg') srcs.push(ops[i].value); }
  var disp=memop&&memop.disp?memop.disp:0;
  var bn=memop?memop.base:null, ix=memop?memop.index:null;
  var pcabs=addr;
  return function(ctx){
    try{
      var baseA = bn? readreg(ctx, bn): ptr(0);
      var ea = baseA.add(disp);
      if(ix) ea=ea.add(readreg(ctx,ix));
      // stp writes two slots; just test first src ea and ea+8
      totalStores++;
      var d = ea.sub(BUF_LO).toInt32();
      if(d> -0x200 && d < 0x200){ if(nearby.length<400) nearby.push({pc_off:d, mnem:mnem}); }
      var inRange = (d>=0 && d<64);  // widen to 64 to catch stp q (32..) + buf_150 right below
      if(!inRange) return;
      var m=Process.findModuleByAddress(pcabs); var pcd=m?(m.name+'+'+pcabs.sub(m.base).toString()):pcabs.toString();
      var snap={}; for(var k=0;k<=28;k++){ snap['x'+k]=readreg(ctx,'x'+k).toString(); }
      hits.push({pc:pcd, mnem:mnem, ea:ea.sub(BUF_LO).toInt32(), srcs:srcs, lr:readreg(ctx,'x30').toString(), regs:snap});
    }catch(e){}
  };
}
var lastState=null, states=[];
function snapCallout(addr){
  var m=Process.findModuleByAddress(addr); var pcd=m?(m.name+'+'+addr.sub(m.base).toString()):addr.toString();
  return function(ctx){
    try{ var cur=hx(BUF_LO,32); if(cur!==lastState){ states.push({pc:pcd, st:cur}); lastState=cur; } }catch(e){}
  };
}
function tf(iterator){
  var insn;
  while((insn=iterator.next())!==null){
    var o=parseInt(insn.address.sub(base).toString(),16);
    if(o>=0x15e000 && o<0x164000 && insn.mnemonic.indexOf('st')===0){
      try{ iterator.putCallout(snapCallout(insn.address)); }catch(e){}
    }
    iterator.keep();
  }
}
function poll(){ lib=Process.findModuleByName('libcdssdk.so'); if(lib){ base=lib.base; arm(); } else setTimeout(poll,150); }
function arm(){
  Interceptor.attach(base.add(FOFF),{
    onEnter:function(a){ if(!sigActive) return; this.idx=callIdx++; this.outp=a[2]; this.len=a[1].toInt32(); },
    onLeave:function(r){ if(!sigActive||this.idx===undefined) return; try{cap.sha=cap.sha||[]; cap.sha.push({idx:this.idx});}catch(e){}
      cap.shaout=cap.shaout||[]; cap.shaout.push({idx:this.idx,len:this.len,out:hx(this.outp,32)}); if(this.idx===0 && !following){ var tid=Process.getCurrentThreadId(); Stalker.follow(tid,{transform:tf}); following=true; cap.tid=tid; }
    }
  });
  Interceptor.attach(base.add(CALLOFF),{
    onEnter:function(a){ if(!sigActive) return;
      var c=this.context, sp=c.sp;
      cap.M=hx(c.x0,70);
      var pf8=sp.add(0xf8).readPointer(); cap.buf_f8=hx(pf8,32); cap.buf_f8_addr=pf8.toString(); cap.ptr_eq_BUFLO=(BUF_LO?pf8.equals(BUF_LO):null); cap.buf_at_buflo=BUF_LO?hx(BUF_LO,32):null;
      if(following){ try{Stalker.unfollow(cap.tid);}catch(e){} following=false; }
    }
  });
  send({k:'armed', base:base.toString()});
}
Java.perform(function(){
  var Impl=Java.use('com.coupang.mobile.signature.SignatureGeneratorImpl');
  try{ Java.use('com.coupang.mobile.signature.SignatureNativeLoader').$new().g(); }catch(e){}
  rpc.exports.sign=function(path, buflo){
    return new Promise(function(resolve){
      Java.perform(function(){
        try{
          BUF_LO=ptr(buflo); BUF_HI=BUF_LO.add(32);
          sigActive=true; callIdx=0; cap={}; hits=[]; states=[]; lastState=null;
          var g=Impl.$new();
          var r=g.signData(path,"9.5.1","com.coupang.mobile",true,"1.1.0");
          cap.code=r.a();
          Stalker.flush();
          sigActive=false;
          cap.hits=hits; cap.states=states;
          resolve(cap);
        }catch(e){ sigActive=false; resolve({err:''+e, stack:e.stack}); }
      });
    });
  };
  poll();
});
