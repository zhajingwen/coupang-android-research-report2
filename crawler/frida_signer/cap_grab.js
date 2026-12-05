import Java from 'frida-java-bridge';
var GRAB=[];
function dumpReq(req){
  try{
    var url=''+req.url();
    if(url.indexOf('cmapi.coupang.com')<0 && url.indexOf('/modular/')<0 && url.indexOf('/v3/')<0) return;
    var hs=req.headers(); var n=hs.size(); var o={};
    for(var i=0;i<n;i++){ o[''+hs.name(i)]=''+hs.value(i); }
    GRAB.push({url:url, method:''+req.method(), headers:o});
    send({k:'grab', url:url, has_xcps:(''+hs.get('x-cp-s')!=='null')});
  }catch(e){ send({k:'dumperr', e:''+e}); }
}
Java.perform(function(){
  var hooked=false;
  function hook(cls){
    try{
      var C=Java.use(cls);
      var ov=C.intercept.overload('okhttp3.Interceptor$Chain');
      ov.implementation=function(chain){ try{ dumpReq(chain.request()); }catch(e){} return ov.call(this, chain); };
      send({k:'hooked', cls:cls}); hooked=true;
    }catch(e){ send({k:'nohook', cls:cls, e:(''+e).slice(0,80)}); }
  }
  hook('okhttp3.internal.http.CallServerInterceptor');
  if(!hooked){
    Java.enumerateLoadedClasses({onMatch:function(name){
      if(name.indexOf('CallServerInterceptor')>=0 || name.indexOf('BridgeInterceptor')>=0) hook(name);
    }, onComplete:function(){ send({k:'enum_done'}); }});
  }
  rpc.exports.grab=function(){ return GRAB; };
  rpc.exports.clear=function(){ GRAB=[]; return true; };
  send({k:'ready'});
});
