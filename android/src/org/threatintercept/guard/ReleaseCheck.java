package org.threatintercept.guard;
import android.content.*;import android.content.pm.*;import android.os.Build;import android.util.Base64;import java.io.*;import java.net.*;import java.nio.charset.StandardCharsets;import java.security.*;import java.security.cert.*;import java.util.*;import java.util.concurrent.atomic.AtomicBoolean;
final class ReleaseCheck {
 static final String SIGNER="9132772789c31f65229e7c6aa107b2bfb79f906326059748f492d8dfa574111a";
 static final String MANIFEST="https://raw.githubusercontent.com/toxi-dev/ThreatIntercept-Guard/main/updates/android-v1.json";
 static final String PUB="MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEA7FwPLMBUpMxNCOIE7PtYUu2IIY/AP3v1YhME02cRkfxxkAzqiJT2GQQKQxnE5FLokU8QSEKlRpXhiBhXLvJxAQ2SeVOV7tUs1n06jMkEI6w+kbvnf1hF2VzNBKRdsugsHplDcKNegiHKQPjvf4k9bSETEe8YSrAQFlEO/Bb+26OylcmY0dr3l7QG7GVec++ddc2L+xW/JmoLIDISujfDgMHpYtbUVw3xLswKZzslUsQIQWfqFsEfrmDPbFUJ1dgSET38tGK6QTMoxeEovx0s+M8ORe0ggknSWqwLlIF6Cc2kNkZSgI5xJQ7YDBqpjTEw/7xxUyPVhpn/z9QeYBM7DR4Iy36CJk7l+AMu/CFiA4WNnQfNuulk2qkZZRxXlKuSoTnUmvME5ivXonz8Bb+AmjrWMdCAobKa3vWu8e0zTpntqgBw1MYYZ4BU8GEoZVHPZueqOFoTctY1MkBEZpOpYjbwvTjAcjpGnbb71q8EiuV2Y53d3g9G3LWb8Xjdc8CnAgMBAAE=";
 static final String PACKAGE="org.threatintercept.guard";
 static final class NoUpdate extends IOException { NoUpdate(){super("You are up to date");} }
 static final class Release {final long version,size;final String name,url,hash; Release(long v,String n,String u,String h,long z){version=v;name=n;url=u;hash=h;size=z;}}
 static String hex(byte[] data){StringBuilder s=new StringBuilder();for(byte b:data)s.append(String.format(Locale.ROOT,"%02x",b&255));return s.toString();}
 static String digest(byte[] raw)throws Exception{return hex(MessageDigest.getInstance("SHA-256").digest(raw));}
 static byte[] signer(PackageInfo p)throws Exception{android.content.pm.Signature[] s=Build.VERSION.SDK_INT>=28&&p.signingInfo!=null?p.signingInfo.getApkContentsSigners():p.signatures;if(s==null||s.length!=1)throw new IOException("Expected exactly one app signer");byte[] cert=s[0].toByteArray();if(!digest(cert).equals(SIGNER))throw new IOException("Untrusted Guard signer");return cert;}
 static int flags(){return Build.VERSION.SDK_INT>=28?PackageManager.GET_SIGNING_CERTIFICATES:PackageManager.GET_SIGNATURES;}
 static Release verifyManifest(byte[] raw,byte[] signature,PublicKey key,long installed)throws Exception {
  java.security.Signature verifier=java.security.Signature.getInstance("SHA256withRSA");verifier.initVerify(key);verifier.update(raw);if(!verifier.verify(signature))throw new IOException("Manifest signature is invalid");
  org.json.JSONObject j=new org.json.JSONObject(new String(raw,StandardCharsets.UTF_8));if(j.getInt("schema")!=1||!j.getString("product").equals("ThreatIntercept Guard")||!j.getString("platform").equals("android"))throw new IOException("Wrong release identity");
  long code=j.getLong("version_code"),size=j.getLong("size");String version=j.getString("version"),url=j.getString("asset_url"),hash=j.getString("sha256");if(code<installed||code>Integer.MAX_VALUE)throw new IOException("Invalid or older signed release");if(!version.matches("[0-9]+\\.[0-9]+\\.[0-9]+")||!hash.matches("[a-f0-9]{64}")||size<1||size>150_000_000)throw new IOException("Invalid release metadata");
  URI uri=new URI(url);if(!"https".equals(uri.getScheme())||!"github.com".equals(uri.getHost())||uri.getUserInfo()!=null||uri.getPort()!=-1||uri.getFragment()!=null||uri.getQuery()!=null||!uri.getRawPath().matches("/toxi-dev/ThreatIntercept-Guard/releases/download/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\\.apk"))throw new IOException("Unsafe release URL");if(code==installed)throw new NoUpdate();return new Release(code,version,url,hash,size);
 }
 static Release check(Context ctx,String url,AtomicBoolean stop)throws Exception {
  PackageInfo installed=ctx.getPackageManager().getPackageInfo(PACKAGE,flags());signer(installed);long installedCode=Build.VERSION.SDK_INT>=28?installed.getLongVersionCode():installed.versionCode;StagedUpdate.pruneInstalled(ctx.getCacheDir(),installedCode);PublicKey key=KeyFactory.getInstance("RSA").generatePublic(new java.security.spec.X509EncodedKeySpec(Base64.decode(PUB,Base64.DEFAULT)));
  org.json.JSONObject envelope=new org.json.JSONObject(new String(FeedStore.download(url+"?check="+System.currentTimeMillis(),32768,stop),StandardCharsets.UTF_8));byte[] payload=Base64.decode(envelope.getString("payload_b64"),Base64.DEFAULT),signature=Base64.decode(envelope.getString("signature_b64"),Base64.DEFAULT);return verifyManifest(payload,signature,key,installedCode);
 }
 static File cached(Context ctx,Release r,AtomicBoolean stop)throws Exception{
  if(r==null||stop.get())return null;
  File apk=StagedUpdate.file(ctx.getCacheDir(),r.version,r.hash);
  if(!StagedUpdate.matches(apk,r.size,r.hash,stop))return null;
  PackageInfo installed=ctx.getPackageManager().getPackageInfo(PACKAGE,flags());signer(installed);
  long installedCode=Build.VERSION.SDK_INT>=28?installed.getLongVersionCode():installed.versionCode;
  if(r.version<=installedCode)return null;
  PackageInfo p=ctx.getPackageManager().getPackageArchiveInfo(apk.getAbsolutePath(),flags());
  if(p==null||!PACKAGE.equals(p.packageName)||!(Build.VERSION.SDK_INT>=28?p.getLongVersionCode()==r.version:p.versionCode==r.version))return null;
  signer(p);return apk;
 }
 interface DownloadProgress {void transferred(long done,long total);}
 static File fetch(Context ctx,Release r,AtomicBoolean stop)throws Exception {return fetch(ctx,r,stop,(done,total)->{});}
 static File fetch(Context ctx,Release r,AtomicBoolean stop,DownloadProgress progress)throws Exception {
  // Verified signed manifest authorizes the release URL; redirect to HTTPS GitHub/CDN only, never HTTP.
  File existing=cached(ctx,r,stop);if(existing!=null){progress.transferred(r.size,r.size);return existing;}if(stop.get())throw new InterruptedIOException("Cancelled");URL u=new URL(r.url);File temp=File.createTempFile("guard-update-staging-",".apk",ctx.getCacheDir()),apk=StagedUpdate.file(ctx.getCacheDir(),r.version,r.hash);MessageDigest sha=MessageDigest.getInstance("SHA-256");long size=0;
  try {javax.net.ssl.HttpsURLConnection c=null;try{for(int hops=0;hops<4;hops++){c=(javax.net.ssl.HttpsURLConnection)u.openConnection();c.setInstanceFollowRedirects(false);c.setConnectTimeout(15000);c.setReadTimeout(15000);int response=c.getResponseCode();if(response==200)break;if(response!=301&&response!=302&&response!=303&&response!=307&&response!=308)throw new IOException("HTTP "+response);String loc=c.getHeaderField("Location");c.disconnect();c=null;URL next=new URL(u,loc);if(!next.getProtocol().equals("https")||next.getUserInfo()!=null||next.getPort()!=-1||!(next.getHost().equals("github.com")||next.getHost().equals("release-assets.githubusercontent.com")||next.getHost().equals("objects.githubusercontent.com")))throw new IOException("Untrusted release redirect");u=next;}
   if(c==null||c.getResponseCode()!=200||c.getContentLengthLong()>r.size)throw new IOException("Release download failed or too large");try(InputStream in=c.getInputStream();FileOutputStream out=new FileOutputStream(temp)){byte[] b=new byte[65536];int n;while((n=in.read(b))!=-1){if(stop.get())throw new InterruptedIOException("Cancelled");size+=n;if(size>r.size)throw new IOException("APK size limit");sha.update(b,0,n);out.write(b,0,n);progress.transferred(size,r.size);}out.getFD().sync();}}finally{if(c!=null)c.disconnect();}
   if(size!=r.size||!hex(sha.digest()).equals(r.hash))throw new IOException("APK digest mismatch");PackageInfo p=ctx.getPackageManager().getPackageArchiveInfo(temp.getAbsolutePath(),flags());if(p==null||!PACKAGE.equals(p.packageName)||!(Build.VERSION.SDK_INT>=28?p.getLongVersionCode()==r.version:p.versionCode==r.version))throw new IOException("APK identity or version mismatch");signer(p);if(stop.get())throw new InterruptedIOException("Cancelled");StagedUpdate.publish(temp,apk);return apk;
  }finally{temp.delete();}
 }
}
