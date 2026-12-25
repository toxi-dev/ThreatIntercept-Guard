package org.threatintercept.guard;
import android.content.Context;
import android.util.AtomicFile;
import java.io.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
final class WebFeed {
 static final Object LOCK=new Object();
 static final class Snapshot {
  final Set<String> domains;final long loaded;
  Snapshot(Set<String> d,long t){domains=d;loaded=t;}
  boolean ready(){return !domains.isEmpty()&&System.currentTimeMillis()-loaded<=WebDomains.AGE;}
  String summary(){return domains.size()+" listed domains • "+(ready()?"current list":"no current list; refresh required");}
  String inspect(String value)throws Exception{
   String h=WebDomains.host(value);
   if(h.equals(WebDomains.TEST))return "Test domain detected. This harmless reserved hostname validates the local checker.";
   if(domains.isEmpty())return "No usable threat list. Refresh before checking.";
   String match=WebDomains.matches(h,domains);
   return (match==null?"Not listed: "+h+". This does not establish safety.":"WARNING: listed malicious domain or subdomain. Do not visit: "+h)+(ready()?"":" (Last validated list is stale; refresh recommended.)");
  }
 }
 static AtomicFile cache(Context c){return new AtomicFile(new File(c.getFilesDir(),"web-domains.txt"));}
 static WebDomains parser(Context c)throws IOException{return new WebDomains(c.getResources().openRawResource(R.raw.public_suffix_list));}
 static Snapshot load(Context c){synchronized(LOCK){try{AtomicFile f=cache(c);if(f.getBaseFile().isFile()&&f.getBaseFile().length()<=WebDomains.CAP)return new Snapshot(parser(c).parse(f.readFully(),1000),f.getBaseFile().lastModified());}catch(Exception ignored){}return new Snapshot(Collections.emptySet(),0);}}
 static Snapshot update(Context c,AtomicBoolean stop)throws Exception{synchronized(LOCK){
  Snapshot old=load(c);byte[] raw=FeedStore.download(WebDomains.FEED,WebDomains.CAP,stop);Set<String> checked=parser(c).parse(raw,1000);
  if(!old.domains.isEmpty()&&checked.size()<old.domains.size()/2)throw new IOException("Unexpected list shrink");
  if(stop.get())throw new InterruptedIOException("Cancelled");
  AtomicFile f=cache(c);FileOutputStream out=null;try{out=f.startWrite();out.write(raw);f.finishWrite(out);}catch(Exception e){if(out!=null)f.failWrite(out);throw e;}
  return new Snapshot(checked,System.currentTimeMillis());
 }}
}
