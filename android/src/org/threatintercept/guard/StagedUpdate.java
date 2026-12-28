package org.threatintercept.guard;
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

/** Only release-bound cache filenames are shared with Android's installer. */
final class StagedUpdate {
 static final Pattern NAME=Pattern.compile("guard-update-[1-9][0-9]{0,9}-[a-f0-9]{64}\\.apk");
 static String filename(long code,String hash){
  String name="guard-update-"+code+"-"+hash+".apk";
  if(code<1||code>Integer.MAX_VALUE||!NAME.matcher(name).matches())throw new IllegalArgumentException("Invalid staged update identity");
  return name;
 }
 static File file(File cache,long code,String hash){return new File(cache,filename(code,hash));}
 static boolean matches(File file,long size,String hash,AtomicBoolean stop)throws Exception{
  if(stop.get())throw new InterruptedIOException("Cancelled");
  Path p=file.toPath();
  if(Files.isSymbolicLink(p)||!Files.isRegularFile(p,LinkOption.NOFOLLOW_LINKS)||Files.size(p)!=size||size<1||size>150_000_000L)return false;
  MessageDigest sha=MessageDigest.getInstance("SHA-256");long total=0;
  try(InputStream f=java.nio.channels.Channels.newInputStream(Files.newByteChannel(p,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS))){
   byte[] b=new byte[65536];int n;while((n=f.read(b))!=-1){if(stop.get())throw new InterruptedIOException("Cancelled");total+=n;if(total>size)return false;sha.update(b,0,n);}
  }
  StringBuilder out=new StringBuilder();for(byte b:sha.digest())out.append(String.format(java.util.Locale.ROOT,"%02x",b&255));
  return total==size&&hash.contentEquals(out)&&!stop.get();
 }
 static void publish(File temporary,File target)throws IOException{Files.move(temporary.toPath(),target.toPath(),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);}
 static void pruneInstalled(File cache,long installed){
  try(DirectoryStream<Path> entries=Files.newDirectoryStream(cache.toPath(),"guard-update-*.apk")){
   int count=0;for(Path p:entries){if(++count>128)break;String name=p.getFileName().toString();if(!NAME.matcher(name).matches()||Files.isSymbolicLink(p)||!Files.isRegularFile(p,LinkOption.NOFOLLOW_LINKS))continue;long code=Long.parseLong(name.split("-")[2]);if(code<=installed)Files.deleteIfExists(p);}
  }catch(Exception ignored){}
 }
}
