import Java from 'frida-java-bridge';
rpc.exports = {
  sign: function(path){
    return new Promise(function(resolve){
      Java.perform(function(){
        try{
          var Impl=Java.use('com.coupang.mobile.signature.SignatureGeneratorImpl');
          var g=Impl.$new();
          try{ Java.use('com.coupang.mobile.signature.SignatureNativeLoader').$new().g(); }catch(e){}
          var r=g.signData(path, "9.5.1", "com.coupang.mobile", true, "1.1.0");
          resolve({code:r.a(), xcps:''+r.b()});
        }catch(e){ resolve({err:''+e}); }
      });
    });
  }
};
