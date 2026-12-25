package org.threatintercept.guard;
import android.app.job.*;
import android.content.*;
import java.util.concurrent.atomic.AtomicBoolean;
public final class WebRefreshJob extends JobService {
 static final int ID=1849021;
 static boolean enabled(Context c){return c.getSharedPreferences("web-refresh",0).getBoolean("enabled",false);}
 static boolean scheduled(Context c){return ((JobScheduler)c.getSystemService(Context.JOB_SCHEDULER_SERVICE)).getPendingJob(ID)!=null;}
 static void restore(Context c){if(enabled(c)&&!scheduled(c))configure(c,true);}
 static boolean configure(Context c,boolean on){
  JobScheduler scheduler=(JobScheduler)c.getSystemService(Context.JOB_SCHEDULER_SERVICE);
  if(!on){c.getSharedPreferences("web-refresh",0).edit().putBoolean("enabled",false).apply();scheduler.cancel(ID);return true;}
  JobInfo job=new JobInfo.Builder(ID,new ComponentName(c,WebRefreshJob.class)).setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED).setRequiresBatteryNotLow(true).setPeriodic(24L*60*60*1000).build();
  boolean ok=scheduler.schedule(job)==JobScheduler.RESULT_SUCCESS;
  c.getSharedPreferences("web-refresh",0).edit().putBoolean("enabled",ok).apply();return ok;
 }
 AtomicBoolean stop;
 public boolean onStartJob(JobParameters p){
  if(!getSharedPreferences("web-refresh",0).getBoolean("enabled",false))return false;
  AtomicBoolean token=new AtomicBoolean();stop=token;
  new Thread(()->{
   try{WebFeed.update(this,token);if(!token.get())getSharedPreferences("web-refresh",0).edit().putString("last","Last background refresh succeeded").apply();}
   catch(Exception e){if(!token.get())getSharedPreferences("web-refresh",0).edit().putString("last","Background refresh failed; previous list kept").apply();}
   if(!token.get())jobFinished(p,false);
  },"Guard-feed-refresh").start();
  return true;
 }
 public boolean onStopJob(JobParameters p){if(stop!=null)stop.set(true);return enabled(this);}
}
