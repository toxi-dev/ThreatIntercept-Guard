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
 final AtomicBoolean stopped=new AtomicBoolean();
 volatile WebFeed.Snapshot snapshot;boolean busy=false;
 WebCheckPanel(Activity a,TextView status,EditText input){this.a=a;this.status=status;this.input=input;WebRefreshJob.restore(a);worker.execute(()->{snapshot=WebFeed.load(a);post(snapshot.summary());});}
 void post(String s){a.runOnUiThread(()->{if(!stopped.get())status.setText(s);});}
 void refresh(){if(busy)return;busy=true;status.setText("Downloading and validating threat domains…");
  worker.execute(()->{try{snapshot=WebFeed.update(a,stopped);post(snapshot.summary());}catch(Exception e){snapshot=WebFeed.load(a);post("Refresh failed; previous list kept. "+snapshot.summary());}finally{a.runOnUiThread(()->busy=false);}});
 }
 void check(){String value=input.getText().toString();worker.execute(()->{try{snapshot=WebFeed.load(a);post(snapshot.inspect(value));}catch(Exception e){post("Enter a valid HTTP(S) URL or hostname.");}});}
 void toggleAuto(){boolean next=!WebRefreshJob.enabled(a);boolean ok=WebRefreshJob.configure(a,next);post(ok?(next?"Automatic refresh enabled: Android schedules daily on unmetered network; battery must not be low.":"Automatic refresh disabled."):"Android could not schedule the refresh.");if(ok&&next&&(snapshot==null||!snapshot.ready())){new android.app.AlertDialog.Builder(a).setTitle("Refresh now?").setMessage("Download the warning list now using your current connection, or wait for the next unmetered background refresh.").setPositiveButton("Refresh now",(d,w)->refresh()).setNegativeButton("Wait",null).show();}}
 String autoStatus(){return "Automatic refresh "+(WebRefreshJob.enabled(a)?"enabled":"off")+". "+a.getSharedPreferences("web-refresh",0).getString("last","");}
 void openBrowserGuard(){try{a.startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse(URL)));}catch(Exception e){post("No compatible browser found.");}}
 @Override public void close(){stopped.set(true);worker.shutdownNow();}
}
