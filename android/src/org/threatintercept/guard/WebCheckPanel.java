package org.threatintercept.guard;
import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.widget.*;
import android.util.AtomicFile;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

final class WebCheckPanel implements AutoCloseable {
 static final String URL="https://github.com/toxi-dev/ThreatIntercept-Guard/releases/tag/browser-v0.1.0";
 final Activity a; final TextView status;final EditText input;final ExecutorService worker=Executors.newSingleThreadExecutor();
 final AtomicBoolean stopped=new AtomicBoolean();final AtomicFile cache;
 volatile Set<String> domains=Collections.emptySet();volatile long loaded=0;boolean busy=false;
 WebCheckPanel(Activity a,TextView status,EditText input){
  this.a=a;this.status=status;this.input=input;cache=new AtomicFile(new File(a.getFilesDir(),"web-domains.txt"));
  worker.execute(()->{
   try {if(cache.getBaseFile().isFile()&&cache.getBaseFile().length()<=WebDomains.CAP){domains=parser().parse(cache.readFully(),1000);loaded=cache.getBaseFile().lastModified();}}
   catch(Exception ignored){}
   post(summary());
  });
 }
 WebDomains parser()throws IOException{return new WebDomains(a.getResources().openRawResource(R.raw.public_suffix_list));}
 String summary(){return domains.size()+" listed domains • "+(ready()?"current list":"no current list; refresh required");}
 boolean ready(){return !domains.isEmpty()&&System.currentTimeMillis()-loaded<=WebDomains.AGE;}
 void post(String s){a.runOnUiThread(()->{if(!stopped.get())status.setText(s);});}
 void refresh(){if(busy)return;busy=true;status.setText("Downloading and validating threat domains…");
  worker.execute(()->{try{
   byte[] raw=FeedStore.download(WebDomains.FEED,WebDomains.CAP,stopped);Set<String> checked=parser().parse(raw,1000);if(!domains.isEmpty()&&checked.size()<domains.size()/2)throw new IOException("Unexpected list shrink");
   FileOutputStream out=null;try{out=cache.startWrite();out.write(raw);cache.finishWrite(out);}catch(Exception e){if(out!=null)cache.failWrite(out);throw e;}
   domains=checked;loaded=System.currentTimeMillis();post(summary());
  }catch(Exception e){post("Refresh failed; previous list kept. "+summary());}finally{a.runOnUiThread(()->busy=false);}});
 }
 void check(){String value=input.getText().toString();worker.execute(()->{try{
   String h=WebDomains.host(value);
   if(h.equals(WebDomains.TEST)){post("Test domain detected. This harmless reserved hostname validates the local checker.");return;}
   if(domains.isEmpty()){post("No usable threat list. Refresh before checking.");return;}
   String match=WebDomains.matches(h,domains);post((match==null?"Not listed: "+h+". This does not establish safety.":"WARNING: listed malicious domain or subdomain. Do not visit: "+h)+(ready()?"":" (Last validated list is stale; refresh recommended.)"));
  }catch(Exception e){post("Enter a valid HTTP(S) URL or hostname.");}});
 }
 void openBrowserGuard(){try{a.startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse(URL)));}catch(Exception e){post("No compatible browser found.");}}
 @Override public void close(){stopped.set(true);worker.shutdownNow();}
}
