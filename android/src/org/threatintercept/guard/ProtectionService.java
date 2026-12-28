package org.threatintercept.guard;

import android.app.*;import android.content.*;import android.content.pm.*;import android.os.*;import java.io.*;import java.nio.file.*;import java.nio.file.attribute.*;import java.util.*;import java.util.concurrent.*;import java.util.concurrent.atomic.AtomicBoolean;

/** User-started foreground monitoring of all Android-readable shared storage volumes. */
public final class ProtectionService extends Service {
 public static final String START="org.threatintercept.guard.START_PROTECTION",STOP="org.threatintercept.guard.STOP_PROTECTION";
 static volatile boolean running=false,manualBusy=false,activePurge=false,activeQuarantine=false;static volatile String liveStatus="Off",lastStopReason="";static volatile long sessionRx=-1,sessionTx=-1,lastCompletedDrain=0;static volatile boolean coverageFailed=false;static volatile int pendingInspection=0; long baseRx=-1,baseTx=-1; static volatile int watcherCount=0,checked=0,alerts=0,skips=0,volumeCount=0,completedPasses=0;
 final AtomicBoolean stop=new AtomicBoolean(false);ScheduledExecutorService worker;volatile List<Path> volumeRoots=Collections.emptyList(); LiveCoverage.Cursor cursor; int cursorSkips=0; long nextSweep=0,nextRootRefresh=0; final Deque<String> packageQueue=new ArrayDeque<>();final LinkedHashSet<String> packageEvents=new LinkedHashSet<>();boolean packageOverflow=false; final Map<String,String> apkStamps=new LinkedHashMap<String,String>(128,0.75f,true){protected boolean removeEldestEntry(Map.Entry<String,String> e){return size()>8192;}};boolean quarantine,purgeConfirmed;Map<String,String> trusted=new HashMap<>(),all=new HashMap<>();ReviewedPacket.Effective reviewClaims=ReviewedPacket.empty();final Map<Path,FileObserver> watchers=new ConcurrentHashMap<>();final LinkedHashMap<Path,String> fingerprints=new LinkedHashMap<Path,String>(128,0.75f,true){protected boolean removeEldestEntry(Map.Entry<Path,String> e){return size()>20000;}};final LinkedHashSet<Path> pending=new LinkedHashSet<>();boolean overflow=false;BroadcastReceiver packages;static final int MAX_WATCHERS=512,MAX_PENDING=2048;static final String FOREGROUND="guard_monitor",DETECTION="guard_findings";
 @Override public IBinder onBind(Intent intent){return null;}
 static void ensureChannels(Context context){NotificationManager nm=context.getSystemService(NotificationManager.class);nm.createNotificationChannel(new NotificationChannel(FOREGROUND,"Live device protection",NotificationManager.IMPORTANCE_LOW));nm.createNotificationChannel(new NotificationChannel(DETECTION,"Threat findings",NotificationManager.IMPORTANCE_HIGH));}
 @Override public void onCreate(){super.onCreate();ensureChannels(this);}
 PendingIntent open(){return PendingIntent.getActivity(this,9,new Intent(this,MainActivity.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);}
 Notification notification(String msg){PendingIntent halt=PendingIntent.getService(this,10,new Intent(this,ProtectionService.class).setAction(STOP),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);return new Notification.Builder(this,FOREGROUND).setSmallIcon(android.R.drawable.ic_lock_lock).setContentTitle("ThreatIntercept Guard").setContentText(msg).setContentIntent(open()).addAction(new Notification.Action.Builder(null,"Stop",halt).build()).setOngoing(true).setOnlyAlertOnce(true).setVisibility(Notification.VISIBILITY_PRIVATE).build();}
 void status(String msg){String policy=activePurge?"AUTO-PURGE ON • ":activeQuarantine?"QUARANTINE ON • ":"REVIEW ONLY • ";liveStatus=policy+msg;try{getSystemService(NotificationManager.class).notify(410,notification(liveStatus));}catch(Exception ignored){}}
 @Override public int onStartCommand(Intent intent,int flags,int id){if(intent==null||STOP.equals(intent.getAction())){lastStopReason="";stopSelf();return START_NOT_STICKY;}if(!START.equals(intent.getAction())){stopSelf();return START_NOT_STICKY;}if(running)return START_NOT_STICKY;if(manualBusy){lastStopReason="Finish manual inspection before enabling protection";stopSelf();return START_NOT_STICKY;}
  if(!notificationsEnabled()){lastStopReason="Notifications disabled; enable Guard protection and finding notifications";stopSelf();return START_NOT_STICKY;}
  startForeground(410,notification("Starting device protection"));try{if(!MonitorScope.granted(this))throw new IOException("Shared storage access is required");refreshRoots();if(volumeRoots.isEmpty())throw new IOException("No shared storage volume available");quarantine=intent.getBooleanExtra("quarantine",false);purgeConfirmed=false;activeQuarantine=quarantine;activePurge=purgeConfirmed;lastStopReason="";try(InputStream f=getResources().openRawResource(R.raw.starter_indicators)){trusted.putAll(ScanEngine.parseDefinitions(f));}trusted.putAll(new FeedStore(this).hashes());all.putAll(trusted);try(InputStream f=openFileInput("definitions.txt")){all.putAll(ScanEngine.parseDefinitions(f));}catch(Exception ignored){}loadLocalReviews();
   stop.set(false);running=true;checked=alerts=skips=watcherCount=completedPasses=0;lastCompletedDrain=0;coverageFailed=false;pendingInspection=1;baseRx=android.net.TrafficStats.getTotalRxBytes();baseTx=android.net.TrafficStats.getTotalTxBytes();sessionRx=sessionTx=-1;sampleTraffic();for(ApplicationInfo a:getPackageManager().getInstalledApplications(0))if(packageQueue.size()<4096)packageQueue.add(a.packageName);worker=Executors.newSingleThreadScheduledExecutor();worker.scheduleWithFixedDelay(this::drain,0,1,TimeUnit.SECONDS);
   packages=new BroadcastReceiver(){@Override public void onReceive(Context c,Intent i){if(i.getData()!=null&&worker!=null){String pkg=i.getData().getSchemeSpecificPart();synchronized(packageEvents){if(packageEvents.size()<4096)packageEvents.add(pkg);else packageOverflow=true;}}}};IntentFilter f=new IntentFilter(Intent.ACTION_PACKAGE_ADDED);f.addAction(Intent.ACTION_PACKAGE_REPLACED);f.addDataScheme("package");if(Build.VERSION.SDK_INT>=33)registerReceiver(packages,f,Context.RECEIVER_NOT_EXPORTED);else registerReceiver(packages,f);status("Initial device inspection queued • "+volumeCount+" storage volume(s)");return START_NOT_STICKY;
  }catch(Exception e){lastStopReason="Could not start: "+e.getMessage();stopSelf();return START_NOT_STICKY;}}
 void enqueue(Path p){synchronized(pending){if(pending.size()<MAX_PENDING)pending.add(p);else overflow=true;}}
 void watch(Path directory){try{if(baseFor(directory)==null||Files.isSymbolicLink(directory)||!directory.toRealPath().equals(directory)||!Files.isDirectory(directory,LinkOption.NOFOLLOW_LINKS)||watchers.containsKey(directory))return;}catch(IOException|SecurityException e){skips++;return;}if(watchers.size()>=MAX_WATCHERS)return;try{FileObserver observer=new FileObserver(directory.toString(),FileObserver.CLOSE_WRITE|FileObserver.MOVED_TO|FileObserver.CREATE|FileObserver.DELETE_SELF|FileObserver.MOVE_SELF){@Override public void onEvent(int event,String name){if(stop.get())return;int mask=event&FileObserver.ALL_EVENTS;if(mask==FileObserver.DELETE_SELF||mask==FileObserver.MOVE_SELF){enqueue(directory);return;}if(name!=null&&!name.contains("/")&&!name.equals(".")&&!name.equals("..")){Path p=directory.resolve(name).normalize();if(baseFor(p)!=null&&(mask==FileObserver.CLOSE_WRITE||mask==FileObserver.MOVED_TO||Files.isDirectory(p,LinkOption.NOFOLLOW_LINKS)))enqueue(p);}}};observer.startWatching();watchers.put(directory,observer);watcherCount=watchers.size();}catch(Exception e){skips++;}}
 static boolean notificationsEnabled(Context c){if(Build.VERSION.SDK_INT>=33&&c.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED)return false;NotificationManager nm=c.getSystemService(NotificationManager.class);if(!nm.areNotificationsEnabled())return false;NotificationChannel active=nm.getNotificationChannel(FOREGROUND),alerts=nm.getNotificationChannel(DETECTION);return active!=null&&alerts!=null&&active.getImportance()!=NotificationManager.IMPORTANCE_NONE&&alerts.getImportance()!=NotificationManager.IMPORTANCE_NONE;}
 boolean notificationsEnabled(){return notificationsEnabled(this);}
 Path baseFor(Path p){for(Path root:volumeRoots)if(LiveCoverage.allowed(root,p))return root;return null;}
 void refreshRoots()throws IOException{
  List<Path> roots=new ArrayList<>(new LinkedHashSet<>(MonitorScope.roots(this).values()));
  roots.removeIf(p->!Files.isDirectory(p,LinkOption.NOFOLLOW_LINKS));roots.sort(Comparator.comparing(Path::toString));
  if(!roots.equals(volumeRoots)){volumeRoots=Collections.unmodifiableList(roots);volumeCount=roots.size();if(cursor!=null){cursor.close();cursor=null;}nextSweep=0;for(Path p:new ArrayList<>(watchers.keySet()))if(baseFor(p)==null||!Files.isDirectory(p,LinkOption.NOFOLLOW_LINKS)){FileObserver w=watchers.remove(p);if(w!=null)w.stopWatching();}}
  nextRootRefresh=SystemClock.elapsedRealtime()+120000;
 }
 void loadLocalReviews(){try{ReviewedPacket.Effective updated=ReviewStore.effective(this);if(!updated.sameMatches(reviewClaims)){reviewClaims=updated;fingerprints.clear();apkStamps.clear();}}catch(IOException invalid){reviewClaims=ReviewedPacket.empty();fingerprints.clear();apkStamps.clear();skips++;}}
 void refreshDefinitions()throws Exception{
  Map<String,String> previous=new HashMap<>(all);trusted.clear();try(InputStream f=getResources().openRawResource(R.raw.starter_indicators)){trusted.putAll(ScanEngine.parseDefinitions(f));}trusted.putAll(new FeedStore(this).hashes());all.clear();all.putAll(trusted);try(InputStream f=openFileInput("definitions.txt")){all.putAll(ScanEngine.parseDefinitions(f));}catch(Exception ignored){}if(!previous.equals(all)){fingerprints.clear();apkStamps.clear();}loadLocalReviews();
 }
 void reconcileBatch()throws Exception{
  long now=SystemClock.elapsedRealtime();
  if(now>=nextRootRefresh){refreshRoots();refreshDefinitions();if(packageQueue.isEmpty())for(ApplicationInfo a:getPackageManager().getInstalledApplications(0))if(packageQueue.size()<4096)packageQueue.add(a.packageName);}
  if(cursor==null&&now>=nextSweep&&!volumeRoots.isEmpty()){cursor=new LiveCoverage.Cursor(volumeRoots);cursorSkips=0;}
  if(cursor==null)return;
  long budget=0;int objects=0;
  while(!stop.get()&&!manualBusy&&objects++<128&&budget<128L*1024*1024){
   Path p=cursor.next();
   if(p==null){skips+=Math.max(0,cursor.skipped-cursorSkips);cursor.close();cursor=null;completedPasses++;nextSweep=SystemClock.elapsedRealtime()+120000;break;}
   if(Files.isDirectory(p,LinkOption.NOFOLLOW_LINKS)){watch(p);continue;}
   try{long n=Files.size(p);if(n>QuarantineMove.LIMIT){skips++;continue;}budget+=n;check(p);}catch(IOException e){skips++;}
  }
  if(cursor!=null){skips+=Math.max(0,cursor.skipped-cursorSkips);cursorSkips=cursor.skipped;}
 }
 void sampleTraffic(){long rx=android.net.TrafficStats.getTotalRxBytes(),tx=android.net.TrafficStats.getTotalTxBytes();sessionRx=baseRx>=0&&rx>=baseRx?rx-baseRx:-1;sessionTx=baseTx>=0&&tx>=baseTx?tx-baseTx:-1;}
 void drain(){if(stop.get())return;sampleTraffic();try{
  if(!notificationsEnabled()){lastStopReason="Notifications disabled; monitoring stopped";stopSelf();return;}if(!MonitorScope.granted(this)){lastStopReason="Permission revoked; monitoring stopped";stopSelf();return;}
  if(manualBusy)return;
  synchronized(packageEvents){while(packageQueue.size()<4096&&!packageEvents.isEmpty()){Iterator<String> event=packageEvents.iterator();String pkg=event.next();event.remove();if(!packageQueue.contains(pkg))packageQueue.addFirst(pkg);}if(packageOverflow){nextRootRefresh=0;packageOverflow=false;}}
  List<Path> work=new ArrayList<>();boolean rescan;
  synchronized(pending){Iterator<Path> i=pending.iterator();while(i.hasNext()&&work.size()<16){work.add(i.next());i.remove();}rescan=overflow;overflow=false;}
  for(Path p:work){if(stop.get())break;if(manualBusy){enqueue(p);continue;}if(baseFor(p)==null)continue;if(Files.isDirectory(p,LinkOption.NOFOLLOW_LINKS)){watch(p);rescan=true;}else if(Files.isRegularFile(p,LinkOption.NOFOLLOW_LINKS)){fingerprints.remove(p);check(p);}}
  if(rescan)nextSweep=0;
  if(!packageQueue.isEmpty()&&!stop.get()&&!manualBusy)scanInstalled(packageQueue.removeFirst());
  if(!stop.get()&&!manualBusy)reconcileBatch();
  if(volumeRoots.isEmpty()){lastStopReason="No readable shared volumes; monitoring stopped";stopSelf();return;}
  for(Path p:new ArrayList<>(watchers.keySet()))if(!Files.isDirectory(p,LinkOption.NOFOLLOW_LINKS)||baseFor(p)==null){FileObserver w=watchers.remove(p);if(w!=null)w.stopWatching();}
  watcherCount=watchers.size();
  synchronized(pending){pendingInspection=pending.size();}synchronized(packageEvents){pendingInspection+=packageEvents.size();}pendingInspection+=packageQueue.size()+(cursor!=null?1:0);lastCompletedDrain=SystemClock.elapsedRealtime();coverageFailed=false;
  status(volumeCount+" volumes • "+checked+" inspected • "+alerts+" alerts • "+completedPasses+" completed storage passes"+(cursor!=null||!packageQueue.isEmpty()?" • inspecting":" • watching")+" • "+watcherCount+" live watchers; other folders revisited periodically");
 }catch(Exception e){skips++;coverageFailed=true;status("Monitoring incomplete: "+e.getClass().getSimpleName());}}
 static String stamp(BasicFileAttributes a){return InspectionStamp.key(a);}
 void check(Path p){try{Path base=baseFor(p);if(stop.get()||base==null||Files.isSymbolicLink(p)||!p.toRealPath().equals(p)||!Files.isRegularFile(p,LinkOption.NOFOLLOW_LINKS)){skips++;return;}BasicFileAttributes before=Files.readAttributes(p,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);String stamp=stamp(before);if(stamp.equals(fingerprints.get(p)))return;if(before.size()>QuarantineMove.LIMIT){skips++;fingerprints.put(p,stamp);return;}ScanEngine.Result r;try(InputStream in=java.nio.channels.Channels.newInputStream(Files.newByteChannel(p,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS))){r=ScanEngine.reviewed(ScanEngine.scan(in,p.getFileName().toString(),all,stop),reviewClaims);}BasicFileAttributes after=Files.readAttributes(p,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);if(!InspectionStamp.complete(before,after,r.bytes)){enqueue(p);return;}fingerprints.put(p,stamp);checked++;if(r.status.equals("NO MATCH"))return;boolean confirmed=false;boolean localOnly=r.status.equals("LOCAL REVIEW")||r.status.equals("IMPORTED REVIEW");String verdict=r.status.equals("IMPORTED REVIEW")?"Imported review claim":localOnly?"Locally reviewed exact hash":r.status.equals("TEST SIGNATURE")?"Harmless EICAR test":r.status.equals("HASH MATCH")?"Published or imported hash match — review":"Review required";String action="Original retained; review manually";Path scope=LiveCoverage.mutationScope(base,p);if(quarantine&&!localOnly&&scope==null&&!r.status.equals("TEST SIGNATURE"))action="Outside safe automatic quarantine locations; original retained for review";if(quarantine&&!localOnly&&scope!=null&&!r.status.equals("TEST SIGNATURE")){try{QuarantineStore store=new QuarantineStore(this);QuarantineStore.Entry entry=store.quarantine(scope,p,r.sha256,verdict,confirmed);action="Moved to recoverable private quarantine";if(PurgePolicy.allowed(purgeConfirmed&&!stop.get()&&notificationsEnabled(),confirmed,r.status,r.sha256,true,entry.confirmed,entry.hash)){try{if(!recordAlert("Auto-purge authorized; verified quarantine candidate: "+p.getFileName()+" • SHA-256 "+r.sha256))throw new IOException("Could not durably record purge authorization");if(stop.get()||!notificationsEnabled())throw new IOException("Protection stopped or notifications disabled; purge retained");store.erase(entry,stop);action="Known trusted exact hash permanently erased after verified quarantine (enabled policy) • SHA-256 "+r.sha256;}catch(Exception error){action="Recoverably quarantined; permanent erase refused, review retained item ("+error.getMessage()+")";}}}catch(Exception error){action="Quarantine unavailable or incomplete; check the original and quarantine list ("+error.getMessage()+")";}}alert(verdict,p.getFileName().toString(),action);}
 catch(Exception e){if(!stop.get())skips++;}}
 void scanInstalled(String pkg){
  if(stop.get()||manualBusy||!notificationsEnabled()||!MonitorScope.granted(this))return;
  try{
   ApplicationInfo a=getPackageManager().getApplicationInfo(pkg,0);ArrayList<String> files=new ArrayList<>();
   if(a.sourceDir!=null)files.add(a.sourceDir);if(a.splitSourceDirs!=null)Collections.addAll(files,a.splitSourceDirs);
   for(String path:files){
    if(stop.get()||manualBusy){nextRootRefresh=0;break;}
    try{
     Path apk=Paths.get(path);BasicFileAttributes before=InspectionStamp.read(apk);
     String fp=InspectionStamp.key(before);
     if(fp.equals(apkStamps.get(path)))continue;
     if(before.size()>QuarantineMove.LIMIT){skips++;continue;}
     ScanEngine.Result r;
     try(InputStream in=java.nio.channels.Channels.newInputStream(Files.newByteChannel(apk,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS))){
      r=ScanEngine.reviewed(ScanEngine.scan(in,"installed.apk",all,stop),reviewClaims);
     }
     if(!InspectionStamp.complete(before,InspectionStamp.read(apk),r.bytes)){apkStamps.remove(path);skips++;nextRootRefresh=0;continue;}
     apkStamps.put(path,fp);checked++;
     if(r.status.equals("HASH MATCH")||r.status.equals("REVIEW")||r.status.equals("LOCAL REVIEW")||r.status.equals("IMPORTED REVIEW"))
      alert(r.status.equals("IMPORTED REVIEW")?"Imported app review claim":r.status.equals("LOCAL REVIEW")?"Locally reviewed app hash":"Installed app review",pkg,"Android requires user-approved uninstall; no app removal was attempted");
    }catch(Exception e){if(!stop.get())skips++;}
   }
  }catch(Exception e){if(!stop.get())skips++;}
 }
 boolean recordAlert(String msg){android.content.SharedPreferences pref=getSharedPreferences("protection",MODE_PRIVATE);String old=pref.getString("alerts","");String joined=new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm",Locale.US).format(new Date())+" — "+msg+"\n"+old;if(joined.length()>10000)joined=joined.substring(0,10000);return pref.edit().putString("alerts",joined).commit();}
 void alert(String verdict,String name,String action){alerts++;String msg=verdict+" • "+name+" • "+action;recordAlert(msg);try{getSystemService(NotificationManager.class).notify(420+alerts%30,new Notification.Builder(this,DETECTION).setSmallIcon(android.R.drawable.ic_dialog_alert).setContentTitle(verdict).setContentText("Guard found something that needs your review").setStyle(new Notification.BigTextStyle().bigText(msg)).setContentIntent(open()).setAutoCancel(true).setVisibility(Notification.VISIBILITY_PRIVATE).build());}catch(Exception ignored){}status(watcherCount+" folders watched • "+alerts+" alerts • "+skips+" skips");}
 @Override public void onDestroy(){stop.set(true);running=false;lastCompletedDrain=0;coverageFailed=false;pendingInspection=0;activePurge=false;activeQuarantine=false;sessionRx=sessionTx=-1;liveStatus=lastStopReason.isEmpty()?"Off":"Off • "+lastStopReason;if(packages!=null)try{unregisterReceiver(packages);}catch(Exception ignored){}if(worker!=null){worker.shutdownNow();final ScheduledExecutorService ending=worker;new Thread(()->{try{ending.awaitTermination(10,TimeUnit.SECONDS);}catch(InterruptedException ignored){}if(ending.isTerminated()&&cursor!=null){try{cursor.close();}catch(Exception ignored){}}},"guard-monitor-cleanup").start();}for(FileObserver w:new ArrayList<>(watchers.values()))try{w.stopWatching();}catch(Exception ignored){}watchers.clear();watcherCount=0;stopForeground(STOP_FOREGROUND_REMOVE);super.onDestroy();}
}
