import Java from 'frida-java-bridge';
var CAP=null;
Java.perform(function(){
  var D=Java.use('com.coupang.mobile.device.security.sdk.DeviceSecuritySdk');
  D.s.overload('java.lang.String','java.lang.String','long','boolean','java.lang.String')
   .implementation=function(headers,partial,ts,open,ver){
     var out=this.s(headers,partial,ts,open,ver);
     if(partial&&(''+partial)!=='null'){
       CAP={headers:''+headers, partial:''+partial, ts:''+ts, ver:''+ver, out:''+out};
     }
     return out;
   };
  var Impl=Java.use('com.coupang.mobile.signature.SignatureGeneratorImpl');
  try{ Java.use('com.coupang.mobile.signature.SignatureNativeLoader').$new().g(); }catch(e){}
  rpc.exports.sign=function(path){ return new Promise(function(resolve){ Java.perform(function(){
    try{ CAP=null; var g=Impl.$new();
      var r=g.signData(path,"9.5.1","com.coupang.mobile",true,"1.1.0");
      resolve({code:r.a(), xcps:''+r.b(), cap:CAP});
    }catch(e){ resolve({err:''+e}); } });});};
});
