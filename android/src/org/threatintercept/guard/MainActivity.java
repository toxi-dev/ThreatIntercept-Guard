package org.threatintercept.guard;
import android.app.*;
import android.content.*;
import android.content.pm.*;
import android.database.Cursor;
import android.graphics.Color;
import android.net.Uri;
import android.os.*;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.os.storage.StorageManager;
import android.os.storage.StorageVolume;
import java.nio.file.Path;
import java.nio.file.Paths;
import android.Manifest;
import android.view.*;
import android.widget.*;
import java.io.*;
import java.util.*;
import java.security.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

public final class MainActivity extends Activity {
  final int BG=GuardUi.BG,CARD=GuardUi.CARD,WHITE=GuardUi.WHITE,MUTED=GuardUi.MUTED,RED=GuardUi.RED;
  final ArrayList<ScrollView> scrolls=new ArrayList<>(); TextView homeMonitorCount;
  final int FILES=1,TREE=2,DEFS=3,RESTORE_COPY=5,EXPORT_REVIEWS=6,IMPORT_REVIEWS=7;
  byte[] pendingReviewExport; volatile ReviewedPacket.Effective reviewClaims=ReviewedPacket.empty(); TextView reviewSummary; boolean importingReviews=false;
  QuarantineStore.Entry pendingRestore; TextView liveProtectionLabel,protectionState,protectionDetail,homeLast,homeAccess; Button homeProtect; ShieldMark stateShield; Button protectionToggle; Switch quarantineSwitch,purgeSwitch; TextView protectionAccess,homeAlerts,protectionAlerts; TextView monitoredFiles,monitorAlerts,monitoredFolders; boolean previousRunning=false;int pendingAccess=0;static final int ACCESS_SCAN=1,ACCESS_PROTECT=2,ACCESS_FILES_SETTINGS=60,ACCESS_ALERT_SETTINGS=61; Handler liveHandler=new Handler(Looper.getMainLooper()); final Runnable liveRefresh=new Runnable(){public void run(){refreshDashboard();liveHandler.postDelayed(this,1500);}};
  Button updateCheckButton,updateInstallButton,updateCancelButton; ProgressBar updateBar; boolean updateTask=false; long updateUiTick=0L;
  void refreshUpdateControls(){if(updateCheckButton==null)return;updateCheckButton.setEnabled(!active);updateInstallButton.setEnabled(!active&&(staged||available!=null));updateCancelButton.setEnabled(updateTask);}
  void refreshDashboard(){
    refreshUpdateControls();
    boolean running=ProtectionService.running;
    String title=ProtectionHealth.state(running,ProtectionService.manualBusy,ProtectionService.coverageFailed,ProtectionService.lastCompletedDrain,SystemClock.elapsedRealtime(),ProtectionService.completedPasses,ProtectionService.pendingInspection,ProtectionService.skips);
    String detail=running?(ProtectionService.manualBusy?"Manual scan in progress. Monitoring resumes when it ends.":ProtectionService.liveStatus+" • "+ProtectionService.skips+" skipped/unavailable • "+ProtectionService.pendingInspection+" queued items / active sweep"+(title.equals("Waiting for inspection progress")?" • Last completed check over two minutes ago.":"")):ProtectionService.lastStopReason.isEmpty()?"Enable monitoring for readable storage and visible apps.":ProtectionService.lastStopReason;
    int tone=ProtectionHealth.ready(title)?0xff75dcb1:0xffffc27a;
    if(stateShield!=null)stateShield.state(tone,ProtectionHealth.ready(title));
    if(monitoredFiles!=null){GuardUi.replaceText(monitoredFiles,running?String.valueOf(ProtectionService.checked):"—");GuardUi.replaceText(monitorAlerts,running?String.valueOf(ProtectionService.alerts):"—");GuardUi.replaceText(monitoredFolders,running?String.valueOf(ProtectionService.volumeCount):"—");}
    if(homeStatus!=null){GuardUi.replaceText(homeStatus,title);homeStatus.setTextColor(tone);}
    if(homeMonitorCount!=null){homeMonitorCount.setVisibility(running?View.VISIBLE:View.GONE);if(running)GuardUi.replaceText(homeMonitorCount,ProtectionService.checked+" inspected  ·  "+ProtectionService.alerts+" alerts");}
    if(liveProtectionLabel!=null)GuardUi.replaceText(liveProtectionLabel,running?"Monitoring only accessible files and visible apps.":ProtectionService.lastStopReason.isEmpty()?"Monitor downloads, shared files and visible apps.":ProtectionService.lastStopReason);
    if(protectionState!=null){GuardUi.replaceText(protectionState,title);protectionState.setTextColor(tone);}
    if(protectionDetail!=null)GuardUi.replaceText(protectionDetail,detail);
    if(homeProtect!=null)GuardUi.replaceText(homeProtect,running?"Manage protection":"Turn on protection");
    if(protectionToggle!=null)GuardUi.replaceText(protectionToggle,running?"Stop protection":"Turn on protection");
    if(quarantineSwitch!=null&&purgeSwitch!=null){if(previousRunning&&!running)purgeSwitch.setChecked(false);quarantineSwitch.setEnabled(!running);purgeSwitch.setEnabled(false);if(running){quarantineSwitch.setChecked(ProtectionService.activeQuarantine);purgeSwitch.setChecked(ProtectionService.activePurge);}}
    previousRunning=running;
    if(protectionAccess!=null){GuardUi.replaceText(protectionAccess,hasStorage()?"Shared storage access enabled":"Storage permission required");protectionAccess.setTextColor(hasStorage()?0xff75dcb1:0xffffc27a);}
    if(homeLast!=null){String h=getPreferences(0).getString("history","");int end=h.indexOf('\n');GuardUi.replaceText(homeLast,active?"Operation in progress":h.isEmpty()?"No completed operations yet":end<0?h:h.substring(0,end));}
    if(homeAccess!=null){GuardUi.replaceText(homeAccess,hasStorage()?"Files: allowed":"Files: not allowed");homeAccess.setTextColor(hasStorage()?MUTED:GuardUi.AMBER);}
    boolean alertsReady=ProtectionService.notificationsEnabled(this);
    if(homeAlerts!=null){GuardUi.replaceText(homeAlerts,alertsReady?"Alerts: allowed":"Alerts: not allowed");homeAlerts.setTextColor(alertsReady?MUTED:GuardUi.AMBER);}
    if(protectionAlerts!=null)GuardUi.replaceText(protectionAlerts,alertsReady?"Protection notifications allowed":"Protection notifications blocked • enable both notification categories");
  }
  final ExecutorService worker=Executors.newSingleThreadExecutor();
  final AtomicBoolean stop=new AtomicBoolean(false);
  volatile boolean active=false;
  volatile Map<String,String> definitions=Collections.emptyMap();
  Map<String,String> bundled=Collections.emptyMap(), imported=Collections.emptyMap(); FeedStore feeds; volatile int importedCount=0;
  final ArrayList<LinearLayout> pages=new ArrayList<>(); final ArrayList<Button> tabs=new ArrayList<>(); LinearLayout content; TextView feedLabel,historyLabel,homeStatus,homeCount,updateStatus,accessLabel,fileLabel,metricFiles,metricFinds,metricReview,metricSkipped; int page=0; ReleaseCheck.Release available; boolean staged=false;
  void useDefinitions(Map<String,String> custom){imported=custom;Map<String,String> all=new HashMap<>(bundled);if(feeds!=null)all.putAll(feeds.hashes());all.putAll(custom);importedCount=custom.size();definitions=Collections.unmodifiableMap(all);}
  NetworkPanel networkPanel; LinearLayout body,results; TextView status,counters,defsLabel; ProgressBar spinner; Button cancel;
  int examined,hits,review,errors,skipped,appsReviewed; long bytes,lastProgress,workingBytes; boolean findingsOmitted=false; int queuedFindings; static final int LIMIT=5000;
  final List<String> history=new ArrayList<>();
  int dp(float x){return (int)(x*getResources().getDisplayMetrics().density+.5f);}
  TextView text(LinearLayout parent,String value,int size,int color){
    TextView t=GuardUi.label(this,value,size,color,false);parent.addView(t,new LinearLayout.LayoutParams(-1,-2));return t;
  }
  android.graphics.drawable.GradientDrawable surface(int color,int radius,int border){return GuardUi.surface(this,color,radius,border);}
  Button button(LinearLayout parent,String label,Runnable click){
    boolean primary=label.equals("Full scan")||label.equals("Start full scan")||label.equals("Set up live protection")||label.equals("Start live protection")||label.equals("Turn on protection");
    Button b=GuardUi.button(this,label,primary,click);LinearLayout.LayoutParams l=new LinearLayout.LayoutParams(-1,-2);l.topMargin=dp(8);parent.addView(b,l);return b;
  }
  LinearLayout card(String title){return GuardUi.card(this,body,title);}
  LinearLayout column(){return GuardUi.column(this);}
  void nav(int n){
    if(n<0||n>=pages.size())return;
    boolean changed=page!=n; page=n;
    if(networkPanel!=null)networkPanel.setVisible(n==5);
    for(int i=0;i<pages.size();i++){
      ScrollView sc=scrolls.get(i);boolean show=i==n;
      sc.animate().cancel();sc.setVisibility(show?View.VISIBLE:View.GONE);sc.setAlpha(1f);
      boolean selected=show||(n==3&&i==4);
      Button tab=tabs.get(i);tab.setSelected(selected);tab.setTextColor(selected?GuardUi.RED:MUTED);
      tab.setCompoundDrawablesWithIntrinsicBounds(null,new NavGlyph(i,selected?0xffff7685:MUTED,dp(22)),null,null);
      tab.setBackground(GuardUi.ripple(this,0x0014181e,0,4));
    }
    if(changed&&android.animation.ValueAnimator.areAnimatorsEnabled()){
      ScrollView sc=scrolls.get(n);sc.setAlpha(1f);
    }
    refreshDashboard();if(n==3&&historyLabel!=null)historyLabel.setText(getPreferences(0).getString("history","No completed scans."));
  }
  void makePage(ScrollView sc){
    body=new GuardUi.BoundedColumn(this,680);body.setOrientation(1);body.setPadding(dp(20),dp(8),dp(20),dp(24));
    sc.addView(body,new FrameLayout.LayoutParams(-1,-2,Gravity.TOP|Gravity.CENTER_HORIZONTAL));pages.add(body);scrolls.add(sc);
  }
  void section(String title,String subtitle){
    TextView h=text(body,title,25,WHITE);h.setTypeface(android.graphics.Typeface.create("sans-serif-medium",0));if(android.os.Build.VERSION.SDK_INT>=28)h.setAccessibilityHeading(true);
    if(!subtitle.isEmpty()){TextView sub=text(body,subtitle,14,MUTED);sub.setPadding(0,0,0,dp(8));}
  }
  void eyebrow(LinearLayout p,String label){TextView t=text(p,label,11,MUTED);t.setLetterSpacing(.10f);t.setTypeface(android.graphics.Typeface.create("sans-serif-medium",0));}
  void actionCard(String title,String sub,String action,Runnable r){LinearLayout c=card(title);text(c,sub,14,MUTED);button(c,action,r);}
  void openPrivacy(){startActivity(new Intent(this,PrivacyCheckActivity.class));}
  void loadReviews(){
    try{reviewClaims=ReviewStore.effective(this);
      if(reviewSummary!=null)reviewSummary.setText(reviewClaims.localRecords+" local reviews · "+reviewClaims.importedClaims+" imported claims\n"+reviewClaims.local.size()+" local reported hashes · "+reviewClaims.imported.size()+" imported-only advisory hashes"+(reviewClaims.suppressedByLocal>0?"\n"+reviewClaims.suppressedByLocal+" imported claims superseded by your local review":""));
    }catch(IOException e){reviewClaims=ReviewedPacket.empty();if(reviewSummary!=null)reviewSummary.setText("Reviewed records unavailable. Independent detection remains enabled.");}
  }
  void reviewHub(){
    if(active){Toast.makeText(this,"Finish the current operation first",Toast.LENGTH_SHORT).show();return;}
    loadReviews();String[] options={"Local reviewed records / export","Import reviewed packet","View imported claims"};
    new AlertDialog.Builder(this).setTitle("Reviewed intelligence").setItems(options,(dialog,i)->{
      if(i==0)showReviewRecords();else if(i==1)pickReviewPacket();else if(i==2)showImportedClaims();
    }).setNegativeButton("Close",null).show();
  }
  void pickReviewPacket(){
    if(active||importingReviews){Toast.makeText(this,"Finish the current operation first",Toast.LENGTH_SHORT).show();return;}
    Intent picker=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE)
      .putExtra(Intent.EXTRA_MIME_TYPES,new String[]{"application/json","text/plain","application/octet-stream"})
      .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
    try{startActivityForResult(picker,IMPORT_REVIEWS);}catch(Exception e){Toast.makeText(this,"No file picker available",Toast.LENGTH_LONG).show();}
  }
  void importReviewResult(int result,Intent data){
    if(result!=RESULT_OK||data==null||data.getData()==null)return;
    if(active||importingReviews){Toast.makeText(this,"Finish the current operation, then import again",Toast.LENGTH_SHORT).show();return;}
    final Uri uri=data.getData();importingReviews=true;
    worker.execute(()->{
      try{
        List<ReviewedPacket.Claim> claims=ReviewedPacket.parse(ReviewedPacket.read(getContentResolver().openInputStream(uri)));
        ReviewedPacket.Merge preview=ReviewStore.preview(this,claims);
        runOnUiThread(()->{
          importingReviews=false;if(isFinishing()||isDestroyed())return;
          if(active){Toast.makeText(this,"Finish the current operation, then import again",Toast.LENGTH_SHORT).show();return;}
          confirmReviewedImport(claims,preview);
        });
      }catch(Exception e){
        runOnUiThread(()->{importingReviews=false;if(!isFinishing()&&!isDestroyed())new AlertDialog.Builder(this).setTitle("Review packet refused").setMessage("The selected file is invalid, too large, conflicts with a prior revision, or could not be read. No claims were imported.").setPositiveButton("Close",null).show();});
      }
    });
  }
  void confirmReviewedImport(List<ReviewedPacket.Claim> claims,ReviewedPacket.Merge preview){
    new AlertDialog.Builder(this).setTitle("Import reviewed context?")
      .setMessage(claims.size()+" validated claim(s) · "+preview.updated+" new or revised · "+preview.duplicates+" duplicate · "+preview.stale+" stale.\n\nThese are unsigned review claims from the file you selected. They are stored separately and may only flag a previously unmatched exact fingerprint for review. Your local decisions take precedence. No imported claim can allow, quarantine, delete or suppress an independent threat. Nothing will be uploaded.")
      .setPositiveButton("Import claims",(d,i)->{
        if(active){Toast.makeText(this,"Finish the current operation, then import again",Toast.LENGTH_SHORT).show();return;}
        try{ReviewedPacket.Merge committed=ReviewStore.importPacket(this,claims,true);loadReviews();
          Toast.makeText(this,committed.updated+" new or revised claims · "+committed.duplicates+" duplicate · "+committed.stale+" stale",Toast.LENGTH_LONG).show();
        }catch(IOException e){Toast.makeText(this,"Packet conflicted or could not be saved. No claims imported.",Toast.LENGTH_LONG).show();}
      }).setNegativeButton("Cancel",null).show();
  }
  void showImportedClaims(){
    try{
      Map<String,ReviewedIntel.Record> local=ReviewStore.load(this);
      List<ReviewedPacket.Claim> rows=new ArrayList<>(ReviewStore.imports(this).values());
      rows.sort(Comparator.comparing((ReviewedPacket.Claim c)->c.record.reviewedAt).reversed().thenComparing(c->c.record.id));
      if(rows.isEmpty()){new AlertDialog.Builder(this).setTitle("Imported claims").setMessage("No imported context. Choose a compatible reviewed-intelligence JSON file to import locally.").setPositiveButton("Import reviewed packet",(d,i)->pickReviewPacket()).setNegativeButton("Close",null).show();return;}
      int limit=Math.min(rows.size(),250);String[] labels=new String[limit];
      for(int i=0;i<limit;i++){ReviewedIntel.Record r=rows.get(i).record;labels[i]=r.verdict.replace('_',' ')+" · "+r.hash.substring(0,12)+"… · rev "+r.revision+(local.containsKey(r.hash)?" · local review wins":"");}
      new AlertDialog.Builder(this).setTitle("Imported claims ("+rows.size()+(rows.size()>limit?", latest "+limit:"")+")").setItems(labels,(d,i)->showImportedClaim(rows.get(i),local.get(rows.get(i).record.hash))).setNegativeButton("Close",null).show();
    }catch(IOException e){Toast.makeText(this,"Imported claims unavailable",Toast.LENGTH_LONG).show();}
  }
  void showImportedClaim(ReviewedPacket.Claim claim,ReviewedIntel.Record local){
    ReviewedIntel.Record r=claim.record;String detail="SHA-256\n"+r.hash+"\n\nImported verdict: "+r.verdict.replace('_',' ')+"\nClaimed evidence: "+claim.evidence.replace('_',' ')+"\nClaimed confidence: "+claim.confidence.replace('_',' ')+"\nRevision "+r.revision+" · "+r.reviewedAt+"\n\n"+(local==null?"No matching local decision.":"Your local decision takes precedence: "+local.verdict.replace('_',' ')+".")+"\nThis unsigned claim cannot authorize quarantine or removal, and cannot suppress independent detections.";
    new AlertDialog.Builder(this).setTitle("Imported review claim").setMessage(detail).setPositiveButton("Review locally",(d,i)->reviewHash(r.hash)).setNegativeButton("Close",null).show();
  }
  void reviewHash(String hash){
    if(!ReviewedIntel.eligible(hash))return;
    if(active){Toast.makeText(this,"Finish the current operation before reviewing findings",Toast.LENGTH_SHORT).show();return;}
    try{
      ReviewedIntel.Record before=ReviewStore.load(this).get(hash);
      String current=before==null?"Not reviewed":before.verdict.replace('_',' ');
      String summary="SHA-256\n"+hash+"\n\nCurrent review: "+current+". Only mark a hash malicious after examining reliable evidence. This opinion remains separate from trusted signatures, cannot suppress independent alerts and cannot automatically quarantine or erase files.";
      new AlertDialog.Builder(this).setTitle("Review exact fingerprint").setMessage(summary)
        .setPositiveButton("Mark malicious",(d,j)->confirmReview(hash,"malicious"))
        .setNeutralButton("False positive",(d,j)->confirmReview(hash,"false_positive"))
        .setNegativeButton("Cancel",null).show();
    }catch(IOException e){Toast.makeText(this,"Could not load review records",Toast.LENGTH_LONG).show();}
  }
  void confirmReview(String hash,String verdict){
    if(active)return;
    String label=verdict.equals("malicious")?"Record user-reviewed malicious hash":verdict.equals("revoked")?"Revoke this review":"Record false-positive opinion";
    String detail=verdict.equals("malicious")?"Future scans will alert on this exact fingerprint as user-reported review only. No automatic quarantine or deletion is authorized.":verdict.equals("revoked")?"The local learned match is withdrawn. Independent detections remain enabled.":"This records your opinion only. It never allows or hides an independently detected threat.";
    new AlertDialog.Builder(this).setTitle(label+"?").setMessage(detail).setPositiveButton("Save local review",(d,i)->{
      try{ReviewStore.change(this,hash,verdict);loadReviews();Toast.makeText(this,"Local review saved",Toast.LENGTH_SHORT).show();}
      catch(IOException e){Toast.makeText(this,"Local review could not be saved",Toast.LENGTH_LONG).show();}
    }).setNegativeButton("Cancel",null).show();
  }
  void showReviewRecords(){
    if(active){Toast.makeText(this,"Finish the current operation first",Toast.LENGTH_SHORT).show();return;}
    try{
      List<ReviewedIntel.Record> rows=ReviewedIntel.recent(ReviewStore.load(this).values());
      if(rows.isEmpty()){new AlertDialog.Builder(this).setTitle("Reviewed intelligence").setMessage("No records yet. Finish a scan, inspect evidence and tap Review exact fingerprint on a file finding. No raw file contents are collected.").setPositiveButton("Close",null).show();return;}
      String[] labels=new String[rows.size()];
      for(int i=0;i<rows.size();i++){ReviewedIntel.Record r=rows.get(i);labels[i]=r.verdict.replace('_',' ')+" · "+r.hash.substring(0,12)+"… · rev "+r.revision;}
      new AlertDialog.Builder(this).setTitle("Reviewed intelligence").setItems(labels,(d,i)->reviewRecordActions(rows.get(i))).setPositiveButton("Export selected…",(d,i)->chooseReviewExport(rows)).setNegativeButton("Close",null).show();
    }catch(IOException e){Toast.makeText(this,"Review records unavailable",Toast.LENGTH_LONG).show();}
  }
  void reviewRecordActions(ReviewedIntel.Record r){
    String detail="SHA-256\n"+r.hash+"\n\nVerdict: "+r.verdict.replace('_',' ')+"\nUser-reported · revision "+r.revision+"\n"+r.reviewedAt;
    new AlertDialog.Builder(this).setTitle("Local review").setMessage(detail).setPositiveButton("Change review",(d,i)->reviewHash(r.hash))
      .setNeutralButton("Revoke",(d,i)->confirmReview(r.hash,"revoked")).setNegativeButton("Close",null).show();
  }
  void chooseReviewExport(List<ReviewedIntel.Record> rows){
    if(active)return;
    String[] labels=new String[rows.size()];boolean[] checked=new boolean[rows.size()];
    for(int i=0;i<rows.size();i++){ReviewedIntel.Record r=rows.get(i);labels[i]=r.hash.substring(0,16)+"… · "+r.verdict.replace('_',' ')+" · rev "+r.revision;}
    AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Select up to 25 reviewed hashes")
      .setMultiChoiceItems(labels,checked,(d,i,on)->{checked[i]=on;int count=0;for(boolean x:checked)if(x)count++;if(count>ReviewedIntel.EXPORT_LIMIT){checked[i]=false;((AlertDialog)d).getListView().setItemChecked(i,false);Toast.makeText(this,"Maximum 25 records per export",Toast.LENGTH_SHORT).show();}})
      .setPositiveButton("Continue",null).setNegativeButton("Cancel",null).create();
    dialog.setOnShowListener(v->dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(w->{
      List<ReviewedIntel.Record> selected=new ArrayList<>();for(int i=0;i<rows.size();i++)if(checked[i])selected.add(rows.get(i));
      if(selected.isEmpty()){Toast.makeText(this,"Select at least one reviewed record",Toast.LENGTH_SHORT).show();return;}
      dialog.dismiss();confirmExportReviews(selected);
    }));dialog.show();
  }
  void confirmExportReviews(List<ReviewedIntel.Record> rows){
    if(active)return;
    new AlertDialog.Builder(this).setTitle("Create local reviewed intel export?")
      .setMessage("Export "+rows.size()+" selected SHA-256 records with verdicts, user-reported confidence, review dates, IDs and revisions. No paths, filenames, samples, passwords or account data. Choose a destination yourself. Guard does not upload the file. The file remains under your control.")
      .setPositiveButton("Choose destination",(d,i)->{try{
        pendingReviewExport=ReviewedIntel.export(rows);
        Intent dest=new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("application/json").addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,"ThreatIntercept-reviewed-intel.json").addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        startActivityForResult(dest,EXPORT_REVIEWS);
      }catch(Exception e){pendingReviewExport=null;Toast.makeText(this,"Could not prepare export",Toast.LENGTH_LONG).show();}}).setNegativeButton("Cancel",null).show();
  }
  void exportReviewResult(int result,Intent data){
    final byte[] payload=pendingReviewExport;pendingReviewExport=null;
    if(result!=RESULT_OK||data==null||data.getData()==null||payload==null)return;
    final Uri uri=data.getData();
    worker.execute(()->{try(OutputStream out=getContentResolver().openOutputStream(uri,"wt")){
        if(out==null)throw new IOException("Destination unavailable");out.write(payload);out.flush();
        runOnUiThread(()->Toast.makeText(this,"Reviewed intel exported to your chosen destination",Toast.LENGTH_LONG).show());
      }catch(Exception e){runOnUiThread(()->Toast.makeText(this,"Export could not be written",Toast.LENGTH_LONG).show());}});
  }
  void entry(LinearLayout list,String title,String desc,int glyph,Runnable action){
    LinearLayout row=new LinearLayout(this);row.setGravity(Gravity.CENTER_VERTICAL);row.setPadding(dp(2),dp(9),dp(2),dp(9));row.setMinimumHeight(dp(54));row.setBackground(GuardUi.ripple(this,0x0014181e,0,4));row.setClickable(true);row.setFocusable(true);row.setContentDescription(title+", "+desc);row.setOnClickListener(v->action.run());
    ImageView symbol=new ImageView(this);symbol.setImageDrawable(new NavGlyph(glyph,MUTED,dp(20)));symbol.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
    LinearLayout.LayoutParams icon=new LinearLayout.LayoutParams(dp(25),dp(25));icon.rightMargin=dp(14);row.addView(symbol,icon);
    LinearLayout captions=column();row.addView(captions,new LinearLayout.LayoutParams(0,-2,1));
    TextView h=text(captions,title,16,WHITE);h.setTypeface(android.graphics.Typeface.create("sans-serif-medium",0));h.setPadding(0,0,0,dp(2));
    TextView sub=text(captions,desc,12,MUTED);sub.setPadding(0,0,0,0);
    TextView arrow=GuardUi.label(this,"›",24,MUTED,false);arrow.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);row.addView(arrow,new LinearLayout.LayoutParams(-2,-2));
    list.addView(row,new LinearLayout.LayoutParams(-1,-2));
  }
  LinearLayout group(String name){
    TextView title=text(body,name,18,WHITE);title.setTypeface(android.graphics.Typeface.create("sans-serif-medium",0));if(Build.VERSION.SDK_INT>=28)title.setAccessibilityHeading(true);
    LinearLayout grouped=column();LinearLayout.LayoutParams params=new LinearLayout.LayoutParams(-1,-2);params.bottomMargin=dp(6);body.addView(grouped,params);
    grouped.setBackgroundColor(BG);return grouped;
  }
  @Override public void onCreate(Bundle b){super.onCreate(b);feeds=new FeedStore(this);ProtectionService.ensureChannels(this);if(b!=null)pendingAccess=b.getInt("pendingAccess",0);
    LinearLayout root=column();root.setBackgroundColor(BG);root.setOnApplyWindowInsetsListener((v,in)->{android.graphics.Insets bars=in.getInsets(android.view.WindowInsets.Type.systemBars()|android.view.WindowInsets.Type.ime());v.setPadding(bars.left,bars.top,bars.right,bars.bottom);return in;});
    if(Build.VERSION.SDK_INT<30)root.setOnApplyWindowInsetsListener((v,in)->{v.setPadding(in.getSystemWindowInsetLeft(),in.getSystemWindowInsetTop(),in.getSystemWindowInsetRight(),in.getSystemWindowInsetBottom());return in;});
    getWindow().setStatusBarColor(BG);getWindow().setNavigationBarColor(GuardUi.NAV);
    LinearLayout header=new LinearLayout(this);header.setGravity(Gravity.CENTER_VERTICAL);header.setPadding(dp(20),dp(4),dp(20),dp(4));
    ImageView brand=new ImageView(this);brand.setImageResource(R.drawable.brand_guard);brand.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
    LinearLayout.LayoutParams icon=new LinearLayout.LayoutParams(dp(30),dp(30));icon.rightMargin=dp(11);header.addView(brand,icon);
    LinearLayout headings=column();TextView word=text(headings,"ThreatIntercept Guard",19,WHITE);word.setTypeface(android.graphics.Typeface.create("sans-serif-medium",0));word.setPadding(0,0,0,0);header.addView(headings,new LinearLayout.LayoutParams(0,-2,1));
    ImageView localIcon=new ImageView(this);localIcon.setImageDrawable(new NavGlyph(2,GuardUi.MUTED,dp(18)));localIcon.setContentDescription("Local security");header.addView(localIcon,new LinearLayout.LayoutParams(dp(20),dp(20)));root.addView(header);
    GuardUi.separator(this,root);
    FrameLayout pane=new FrameLayout(this);root.addView(pane,new LinearLayout.LayoutParams(-1,0,1));
    GuardUi.separator(this,root);
    LinearLayout bar=new LinearLayout(this);bar.setGravity(Gravity.CENTER);bar.setPadding(dp(8),dp(2),dp(8),dp(2));bar.setBackgroundColor(GuardUi.NAV);root.addView(bar);
    String[] labels={"Home","Scan","Protect","Activity","More","Network"};
    for(int i=0;i<labels.length;i++){final int index=i;ScrollView sc=new ScrollView(this);sc.setFillViewport(true);sc.setClipToPadding(false);sc.setVerticalScrollBarEnabled(false);sc.setOverScrollMode(View.OVER_SCROLL_IF_CONTENT_SCROLLS);pane.addView(sc,new FrameLayout.LayoutParams(-1,-1));makePage(sc); // pane visibility is controlled by child page parent below
      Button tab=new Button(this);tab.setAllCaps(false);tab.setText(labels[i]);tab.setTextSize(11);tab.setPadding(dp(2),dp(7),dp(2),dp(7));tab.setTypeface(android.graphics.Typeface.create("sans-serif-medium",0));tab.setMinimumHeight(dp(49));tab.setGravity(Gravity.CENTER);tab.setCompoundDrawablePadding(dp(5));tab.setMinWidth(0);tab.setMinimumWidth(0);tab.setOnClickListener(v->nav(index));LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(0,-2,1);lp.leftMargin=dp(2);lp.rightMargin=dp(2);if(i==5)bar.addView(tab,4,lp);else bar.addView(tab,lp);tabs.add(tab);if(i==3)tab.setVisibility(View.GONE);
      if(i==0){
        section("Security centre","");
        LinearLayout heroRow=new LinearLayout(this);heroRow.setGravity(Gravity.CENTER_VERTICAL);body.addView(heroRow,new LinearLayout.LayoutParams(-1,-2));
        stateShield=new ShieldMark(this);LinearLayout.LayoutParams shieldLp=new LinearLayout.LayoutParams(dp(51),dp(51));shieldLp.rightMargin=dp(12);heroRow.addView(stateShield,shieldLp);
        LinearLayout statusStack=column();heroRow.addView(statusStack,new LinearLayout.LayoutParams(0,-2,1));
        homeStatus=text(statusStack,"Live protection is off",21,GuardUi.AMBER);homeStatus.setTypeface(android.graphics.Typeface.create("sans-serif-medium",0));
        homeMonitorCount=text(statusStack,"Monitoring not started",12,MUTED);
        liveProtectionLabel=text(body,"Monitor readable storage and visible apps.",13,MUTED);
        homeProtect=button(body,"Turn on protection",()->{nav(2);if(!ProtectionService.running)startDeviceProtection();});
        LinearLayout access=card("Access");
        LinearLayout accessRow=new LinearLayout(this);access.addView(accessRow);
        LinearLayout accessLabels=column();accessRow.addView(accessLabels,new LinearLayout.LayoutParams(0,-2,1));
        homeAccess=text(accessLabels,"Files: checking",14,MUTED);homeAlerts=text(accessLabels,"Alerts: checking",14,MUTED);
        Button accessButton=GuardUi.button(this,"Manage access",false,()->nav(2));accessRow.addView(accessButton,new LinearLayout.LayoutParams(-2,-2));
        text(access,"Only full scans and live protection need file access. Quick app scans work without it.",12,MUTED);
        LinearLayout scanTile=card("Scan");
        LinearLayout scanButtons=new LinearLayout(this);scanTile.addView(scanButtons);
        Button fullButton=GuardUi.button(this,"Full scan",false,this::fullScan);Button quickButton=GuardUi.button(this,"Quick app scan",false,()->{nav(1);quickScan();});
        LinearLayout.LayoutParams fullLp=new LinearLayout.LayoutParams(0,-2,1);fullLp.rightMargin=dp(4);scanButtons.addView(fullButton,fullLp);
        LinearLayout.LayoutParams quickLp=new LinearLayout.LayoutParams(0,-2,1);quickLp.leftMargin=dp(4);scanButtons.addView(quickButton,quickLp);
        homeLast=text(scanTile,"No completed operations yet",12,MUTED);
        LinearLayout tools=group("Investigate");
        homeCount=text(tools,"Loading local evidence…",14,MUTED);
        entry(tools,"Indicator lookup","Search local SHA-256 research",1,this::indicatorLookup);GuardUi.separator(this,tools);
        entry(tools,"Link checker","Inspect a URL without visiting",5,()->nav(5));GuardUi.separator(this,tools);
        entry(tools,"Quarantine","Review isolated files",2,this::showQuarantine);GuardUi.separator(this,tools);
        entry(tools,"Activity","Recent scans and alerts",3,()->nav(3));GuardUi.separator(this,tools);
        entry(tools,"Privacy check","Password exposure and account breaches",2,this::openPrivacy);GuardUi.separator(this,tools);
        entry(tools,"Reviewed intelligence","Manage local review context",1,this::reviewHub);GuardUi.separator(this,tools);
        entry(tools,"Refresh sources","Download public metadata",1,this::updateDefinitions);
      }
      if(i==1){section("Scan centre","Inspect files and apps, then review the evidence.");LinearLayout live=card("Current operation");status=text(live,"Ready",19,WHITE);fileLabel=text(live,"No scan running",13,MUTED);spinner=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);spinner.setIndeterminate(true);spinner.setIndeterminateTintList(android.content.res.ColorStateList.valueOf(RED));spinner.setVisibility(View.GONE);live.addView(spinner);LinearLayout metrics=new LinearLayout(this);metrics.setOrientation(0);metricFiles=metric(metrics,"Files");metricFinds=metric(metrics,"Matches");metricReview=metric(metrics,"Review");metricSkipped=metric(metrics,"Skipped");live.addView(metrics);counters=text(live,"0 B read  •  0 apps reviewed",13,MUTED);cancel=button(live,"Cancel operation",()->{stop.set(true);status.setText("Cancelling…");});cancel.setEnabled(false);
      LinearLayout full=card("Full scan");text(full,"All readable shared internal and removable storage + visible installed APKs and app privacy review. Android's system and other apps’ private data remain inaccessible.",14,MUTED);accessLabel=text(full,"Checking storage access…",13,WHITE);button(full,"Full scan",()->fullScan());button(full,"Manage file access",()->manageAccess());
      actionCard("Quick scan","Installed base and split APKs plus app advisory and permission review. No storage permission needed.","Quick scan",()->quickScan());LinearLayout custom=card("Custom scan");text(custom,"Choose individual files or a folder with Android’s file picker.",14,MUTED);button(custom,"Scan selected files",()->pick(FILES));button(custom,"Scan a folder",()->pick(TREE));results=card("Findings");text(results,"Evidence, alerts and unavailable files appear after inspection. Unmatched files are counted, not listed individually during full scans.",14,MUTED);}
      if(i==2){
        section("Protection centre","Manage monitoring and choose how to respond to threats.");
        LinearLayout monitor=card("Live device protection");protectionState=text(monitor,"Checking status…",23,WHITE);protectionDetail=text(monitor,"",13,MUTED);
        LinearLayout sessionMetrics=new LinearLayout(this);monitor.addView(sessionMetrics);monitoredFiles=metric(sessionMetrics,"Inspected");monitorAlerts=metric(sessionMetrics,"Alerts");monitoredFolders=metric(sessionMetrics,"Volumes");protectionToggle=button(monitor,"Turn on protection",this::startDeviceProtection);
        LinearLayout access=card("Required access");
        LinearLayout filesRow=new LinearLayout(this);filesRow.setGravity(Gravity.CENTER_VERTICAL);access.addView(filesRow);
        protectionAccess=GuardUi.label(this,"Checking file access",14,MUTED,false);filesRow.addView(protectionAccess,new LinearLayout.LayoutParams(0,-2,1));
        filesRow.addView(GuardUi.button(this,"File access",false,this::manageAccess),new LinearLayout.LayoutParams(-2,-2));
        LinearLayout alertsRow=new LinearLayout(this);alertsRow.setGravity(Gravity.CENTER_VERTICAL);access.addView(alertsRow);protectionAlerts=GuardUi.label(this,"Checking notifications",14,MUTED,false);alertsRow.addView(protectionAlerts,new LinearLayout.LayoutParams(0,-2,1));
        alertsRow.addView(GuardUi.button(this,"Notifications",false,()->openAlertSettings(0)),new LinearLayout.LayoutParams(-2,-2));
        text(access,"Device admin status does not unlock Android’s private app files.",12,MUTED);
        LinearLayout policy=card("Threat response");
        quarantineSwitch=new Switch(this);quarantineSwitch.setText("Quarantine eligible threats");quarantineSwitch.setTextColor(WHITE);quarantineSwitch.setChecked(protectionPrefs().getBoolean("quarantine",false));quarantineSwitch.setPadding(0,dp(10),0,dp(10));quarantineSwitch.setMinHeight(dp(48));quarantineSwitch.setTextSize(15);policy.addView(quarantineSwitch);
        text(policy,"Hold eligible suspected files safely until you review them. Other files stay in place with an alert.",13,MUTED);
        purgeSwitch=new Switch(this);purgeSwitch.setText("Automatic erase unavailable");purgeSwitch.setEnabled(false);purgeSwitch.setTextColor(WHITE);purgeSwitch.setPadding(0,dp(10),0,dp(10));purgeSwitch.setMinHeight(dp(48));purgeSwitch.setTextSize(15);purgeSwitch.setVisibility(View.GONE);policy.addView(purgeSwitch);
        text(policy,"Research indicators require review. Automatic permanent deletion is off.",13,0xffffc27a);
        quarantineSwitch.setOnCheckedChangeListener((v,checked)->{if(!checked)purgeSwitch.setChecked(false);});purgeSwitch.setOnCheckedChangeListener((v,checked)->{if(checked)quarantineSwitch.setChecked(true);});

        text(body,"Covers accessible shared storage and visible APKs. Android/private data and protected system areas are excluded.",12,MUTED);
        actionCard("Quarantine","Review safely isolated files.","View quarantine",()->showQuarantine());
        actionCard("Threat alerts","Review recent findings stored only on this device.","View alerts",()->new AlertDialog.Builder(this).setTitle("Protection alerts").setMessage(protectionPrefs().getString("alerts","No live protection alerts yet.")).setPositiveButton("Close",null).show());
        actionCard("App privacy","Review sensitive permissions, app advisories and signing identities.","Inspect installed apps",()->start("Permission review",()->audit()));
      }
      if(i==3){section("Activity","Review recent operations and protection alerts.");actionCard("Protection alerts","Notifications and actions recorded by live protection.","Review alerts",()->new AlertDialog.Builder(this).setTitle("Protection alerts").setMessage(protectionPrefs().getString("alerts","No live protection alerts yet.")).setPositiveButton("Close",null).show());LinearLayout hist=card("Scan history");historyLabel=text(hist,"No completed scans.",14,WHITE);button(hist,"Clear history",()->new AlertDialog.Builder(this).setTitle("Clear local history?").setPositiveButton("Clear",(d,j)->{getPreferences(0).edit().remove("history").apply();historyLabel.setText("No completed scans.");}).setNegativeButton("Cancel",null).show());}
      if(i==4){section("Tools & settings","Sources, privacy and app updates.");LinearLayout account=group("Privacy & intelligence");
        entry(account,"Indicator lookup","Search exact local research fingerprints",1,this::indicatorLookup);GuardUi.separator(this,account);
        entry(account,"Privacy check","Password exposure and email breach search",2,this::openPrivacy);GuardUi.separator(this,account);
        entry(account,"Reviewed intelligence","Review, import and export local context",1,this::reviewHub);GuardUi.separator(this,account);
        entry(account,"Import reviewed packet","Choose a compatible local JSON file",1,this::pickReviewPacket);reviewSummary=text(account,"Loading reviewed records…",12,MUTED);reviewSummary.setPadding(dp(13),0,dp(13),dp(11));
        LinearLayout device=group("Device and activity");entry(device,"Activity history","Local inspection and protection records",3,()->nav(3));GuardUi.separator(this,device);entry(device,"File access","Manage shared storage permission",2,this::manageAccess);LinearLayout db=card("Threat definitions");defsLabel=text(db,"Loading…",15,WHITE);feedLabel=text(db,"",13,MUTED);text(db,"Manual updates read published ESET hashes and Meta malware/advisory lists over HTTPS. No scan data, file hashes or app inventory is sent.",13,MUTED);button(db,"Update now",()->updateDefinitions());button(db,"Import hash definitions",()->pick(DEFS));button(db,"Remove imported definitions",()->{if(active)return;new AlertDialog.Builder(this).setTitle("Remove imported definitions?").setPositiveButton("Remove",(d,j)->{deleteFile("definitions.txt");useDefinitions(Collections.emptyMap());refreshDefs();}).setNegativeButton("Cancel",null).show();});LinearLayout updates=card("Guard updates");String installedName="Unknown";try{installedName=getPackageManager().getPackageInfo(getPackageName(),0).versionName;}catch(Exception ignored){}text(updates,"Installed version "+installedName,17,WHITE);updateStatus=text(updates,"Check your release channel for available updates.",13,MUTED);updateCheckButton=button(updates,"Check for update",()->checkRelease());updateInstallButton=button(updates,"Install verified update",()->installUpdate());updateBar=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);updateBar.setMax(100);updates.addView(updateBar,new LinearLayout.LayoutParams(-1,dp(8)));updateCancelButton=button(updates,"Cancel update operation",()->{stop.set(true);updateStatus.setText("Cancelling update operation…");});refreshUpdateControls();text(body,"Android 8+ • On-demand scans and opt-in accessible device monitoring. No private-app interception or silent app uninstall. Research indicators are evidence, not proof of compromise. Automatic permanent deletion is unavailable on Android.",12,MUTED);}
      if(i==5){networkPanel=new NetworkPanel(this,body);}
    }
    setContentView(root);try(InputStream f=getResources().openRawResource(R.raw.starter_indicators)){bundled=ScanEngine.parseDefinitions(f);}catch(Exception ignored){}try(InputStream f=openFileInput("definitions.txt")){useDefinitions(ScanEngine.parseDefinitions(f));}catch(Exception e){useDefinitions(Collections.emptyMap());}refreshDefs();loadReviews();nav(b==null?0:Math.min(5,Math.max(0,b.getInt("guardPage",0))));refreshAccess();
  }
  void indicatorLookup(){
    LinearLayout box=new LinearLayout(this);box.setOrientation(LinearLayout.VERTICAL);box.setPadding(dp(20),dp(8),dp(20),dp(12));
    EditText input=new EditText(this);input.setHint("64-character SHA-256");input.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS|android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE);input.setTypeface(android.graphics.Typeface.MONOSPACE);input.setTextSize(13);input.setSingleLine(false);input.setHorizontallyScrolling(false);input.setMinLines(2);input.setMaxLines(3);box.addView(input);
    TextView result=new TextView(this);result.setText("Search exact local evidence. No network request is made.");result.setPadding(0,dp(8),0,dp(8));result.setMaxHeight(dp(210));result.setMovementMethod(new android.text.method.ScrollingMovementMethod());box.addView(result,new LinearLayout.LayoutParams(-1,-2));
    AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Indicator lookup").setView(box).setPositiveButton("Look up locally",null).setNeutralButton("Clear",null).setNegativeButton("Close",null).create();
    dialog.setOnShowListener(ignored->{
      dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v->{input.setText("");result.setText("Search exact local evidence. No network request is made.");});
      dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
        final String hash;try{hash=IndicatorLookup.canonical(input.getText().toString());}catch(IllegalArgumentException e){result.setText(e.getMessage());return;}
        result.setText("Looking up local evidence…");dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(false);
        final Map<String,String> historical=bundled,manual=imported;worker.execute(()->{
          String detail;
          try{
            Map<String,String> matches=new LinkedHashMap<>();
            if(historical.containsKey(hash))matches.put("Bundled historical public research",historical.get(hash));
            matches.putAll(new FeedStore(this).lookup(hash));
            if(manual.containsKey(hash))matches.put("User-imported local list",manual.get(hash)+" · not independently authenticated");
            ReviewedIntel.Record own=ReviewStore.load(this).get(hash);
            ReviewedPacket.Effective claims=ReviewStore.effective(this);
            detail=IndicatorLookup.report(hash,matches,own==null?null:own.verdict.replace('_',' ')+" • "+own.reviewedAt,claims.imported.contains(hash));
          }catch(Exception e){detail="Local evidence unavailable. Try again.";}
          final String report=detail;runOnUiThread(()->{if(dialog.isShowing()){dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(true);if(input.getText().toString().trim().equalsIgnoreCase(hash))result.setText(report);}});
        });
      });
    });dialog.show();
  }
  void refreshDefs(){String count=definitions.size()+" exact file indicators • "+feeds.entries("meta-apps").size()+" app advisories";defsLabel.setText(count+"\n"+importedCount+" imported • EICAR test supported");homeCount.setText(count);feedLabel.setText(feeds.summary());}
  void updateDefinitions(){if(active){Toast.makeText(this,"Finish the current operation first",Toast.LENGTH_SHORT).show();return;}new AlertDialog.Builder(this).setTitle("Update threat definitions?").setMessage("Fetch public research metadata from GitHub (ESET and Meta). Your files, app list and scan results remain local. Depending on the catalog, this may take a few minutes.").setPositiveButton("Update",(d,i)->start("Threat definition update",()->{int ok=0;for(String id:FeedStore.IDS){if(stop.get())break;try{Map<String,String> data=feeds.fetch(id,stop);if(stop.get())break;feeds.save(id,data);ok++;finding("UPDATED",id+" • "+data.size()+" validated entries");}catch(Exception e){if(stop.get())break;errors++;finding("RETAINED PREVIOUS",id+" • "+e.getMessage());}}useDefinitions(imported);finding("DEFINITIONS",ok+" of 3 feeds updated; previous valid feeds retained on errors.");})).setNegativeButton("Cancel",null).show();}
  void checkRelease(){if(active){Toast.makeText(this,"Finish the current operation first",Toast.LENGTH_SHORT).show();return;}active=true;updateTask=true;stop.set(false);available=null;staged=false;updateBar.setProgress(0);refreshUpdateControls();updateStatus.setText("Checking signed app updates…");worker.execute(()->{try{ReleaseCheck.Release r=ReleaseCheck.check(this,ReleaseCheck.MANIFEST,stop);boolean reusable=false;try{reusable=ReleaseCheck.cached(this,r,stop)!=null;}catch(Exception invalid){if(stop.get())throw invalid;}if(stop.get())throw new InterruptedIOException("Cancelled");final boolean cached=reusable;runOnUiThread(()->{available=r;staged=cached;updateBar.setProgress(cached?100:0);updateStatus.setText(cached?"Previously downloaded Guard "+r.name+" verified again. Choose Install verified update.":"Guard "+r.name+" available • signature verified. Choose Install verified update.");});}catch(ReleaseCheck.NoUpdate e){runOnUiThread(()->updateStatus.setText("You’re up to date. Latest signed release verified."));}catch(Exception e){runOnUiThread(()->updateStatus.setText("Could not check for app updates: "+(e.getMessage()==null?e.getClass().getSimpleName():e.getMessage())+". Try again."));}finally{runOnUiThread(()->{active=false;updateTask=false;refreshDashboard();});}});}
  void installUpdate(){if(active)return;if(staged){launchInstaller();return;}if(available==null){Toast.makeText(this,"Check for a newer signed release first",Toast.LENGTH_SHORT).show();return;}new AlertDialog.Builder(this).setTitle("Download signed update?").setMessage("Verify APK digest, size, version and original Guard certificate before Android asks you to install. Protection can remain enabled.").setPositiveButton("Download",(d,i)->downloadRelease(available)).setNegativeButton("Cancel",null).show();}
  void downloadRelease(ReleaseCheck.Release release){
    if(active||release==null)return;
    active=true;updateTask=true;staged=false;stop.set(false);updateUiTick=0;
    updateStatus.setText("Downloading verified update…");updateBar.setProgress(0);refreshDashboard();
    worker.execute(()->{
      boolean ok=false;String result;
      try{
        ReleaseCheck.fetch(this,release,stop,(done,total)->{
          long now=SystemClock.elapsedRealtime();if(done!=total&&now-updateUiTick<250)return;updateUiTick=now;
          final int percent=(int)Math.min(100,done*100/total);
          runOnUiThread(()->{if(updateTask&&!stop.get()){updateBar.setProgress(percent);updateStatus.setText(percent+"% • "+formatBytes(done)+" of "+formatBytes(total)+" • verifying publisher package");}});
        });
        if(stop.get())throw new InterruptedIOException("Cancelled");
        ok=true;result="Verified update ready. Opening Android installer.";
      }catch(Exception e){result=stop.get()?"Update cancelled. No installation started.":"Update not ready: "+(e.getMessage()==null?e.getClass().getSimpleName():e.getMessage());}
      final boolean success=ok;final String message=result;
      runOnUiThread(()->{active=false;updateTask=false;staged=success;updateBar.setProgress(success?100:0);updateStatus.setText(message);refreshDashboard();if(success&&!isFinishing()&&!isDestroyed())launchInstaller();});
    });
  }
  void launchInstaller(){if(!staged||available==null||active)return;if(!getPackageManager().canRequestPackageInstalls()){new AlertDialog.Builder(this).setTitle("Allow Android installation?").setMessage("Android requires you to approve installation from Guard. Return here after enabling it and tap Install verified update.").setPositiveButton("Open Android settings",(d,i)->startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,Uri.parse("package:"+getPackageName())))).setNegativeButton("Cancel",null).show();return;}final ReleaseCheck.Release release=available;active=true;updateTask=true;stop.set(false);updateStatus.setText("Rechecking staged installer…");refreshUpdateControls();worker.execute(()->{
   File verified=null;String failure="Previously downloaded package is missing or changed; download it again.";
   try{verified=ReleaseCheck.cached(this,release,stop);}catch(Exception e){failure=stop.get()?"Installation cancelled.":String.valueOf(e.getMessage());}
   final File file=verified;final String message=failure;runOnUiThread(()->{
    active=false;updateTask=false;staged=file!=null&&!stop.get();refreshDashboard();
    if(!staged){updateBar.setProgress(0);updateStatus.setText(message);return;}
    if(isFinishing()||isDestroyed())return;
    Intent i=new Intent(Intent.ACTION_VIEW);i.setDataAndType(Uri.parse("content://org.threatintercept.guard.update/"+file.getName()),"application/vnd.android.package-archive");i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
    try{startActivity(i);updateStatus.setText("Verified installer handed to Android. Confirm installation there.");}catch(Exception e){updateStatus.setText("Android installer unavailable; verified download retained.");}
   });
  });}

  void openSettings(String action){try{startActivity(new Intent(action));}catch(Exception e){Toast.makeText(this,"Settings page unavailable",Toast.LENGTH_SHORT).show();}}
  void pick(int kind){if(active){Toast.makeText(this,"Finish or cancel the current scan first.",Toast.LENGTH_SHORT).show();return;}
    Intent i=new Intent(kind==TREE?Intent.ACTION_OPEN_DOCUMENT_TREE:Intent.ACTION_OPEN_DOCUMENT);if(kind!=TREE){i.setType(kind==DEFS?"text/*":"*/*");i.addCategory(Intent.CATEGORY_OPENABLE);if(kind==FILES)i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE,true);}i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);startActivityForResult(i,kind);}
  @Override protected void onActivityResult(int request,int result,Intent data){super.onActivityResult(request,result,data);if(request==ACCESS_FILES_SETTINGS||request==ACCESS_ALERT_SETTINGS){resumeAccess(request==ACCESS_ALERT_SETTINGS);return;}if(request==EXPORT_REVIEWS){exportReviewResult(result,data);return;}if(request==IMPORT_REVIEWS){importReviewResult(result,data);return;}if(result!=RESULT_OK||data==null||active)return;
    if(request==RESTORE_COPY&&data.getData()!=null&&pendingRestore!=null){QuarantineStore.Entry item=pendingRestore;pendingRestore=null;Uri uri=data.getData();start("Restore quarantine copy",()->{new QuarantineStore(this).restoreCopy(item,uri);finding("RESTORED COPY","Destination verified. Quarantine copy retained.");});return;}
    if(request==DEFS&&data.getData()!=null){Uri u=data.getData();start("Import definitions",()->importDefs(u));return;}
    if(request==TREE&&data.getData()!=null){Uri u=data.getData();start("Folder inspection",()->scanTree(u));return;}
    if(request==FILES){List<Uri> uris=new ArrayList<>();if(data.getClipData()!=null){for(int j=0;j<data.getClipData().getItemCount()&&j<LIMIT;j++)uris.add(data.getClipData().getItemAt(j).getUri());}else if(data.getData()!=null)uris.add(data.getData());start("File inspection",()->{for(Uri u:uris){if(stop.get())break;scanUri(u);}});}
  }
  interface Job{void run() throws Exception;}
  boolean hasStorage(){return Build.VERSION.SDK_INT>=30?Environment.isExternalStorageManager():checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE)==PackageManager.PERMISSION_GRANTED;}
  void refreshAccess(){refreshDashboard();if(accessLabel!=null){accessLabel.setText(hasStorage()?"Shared storage access granted":"Shared storage access not granted");accessLabel.setTextColor(hasStorage()?0xffa6ddc8:0xffffbf83);}}
  @Override protected void onPause(){super.onPause();liveHandler.removeCallbacks(liveRefresh);if(networkPanel!=null)networkPanel.setVisible(false);}
  @Override protected void onResume(){super.onResume();loadReviews();refreshAccess();liveHandler.removeCallbacks(liveRefresh);liveHandler.postDelayed(liveRefresh,1500);if(networkPanel!=null)networkPanel.setVisible(page==5);}
  @Override protected void onSaveInstanceState(Bundle out){out.putInt("guardPage",page);out.putInt("pendingAccess",pendingAccess);super.onSaveInstanceState(out);}
  void manageAccess(){openFileSettings(0);}
  void openFileSettings(int action){
    if(active){Toast.makeText(this,"Finish the current operation first",Toast.LENGTH_SHORT).show();return;}
    pendingAccess=action;
    try{
      if(Build.VERSION.SDK_INT>=30){
        try{startActivityForResult(new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,Uri.parse("package:"+getPackageName())),ACCESS_FILES_SETTINGS);}
        catch(Exception unavailable){startActivityForResult(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION),ACCESS_FILES_SETTINGS);}
      }else if(!hasStorage()&&!getPreferences(0).getBoolean("askedFiles",false)){getPreferences(0).edit().putBoolean("askedFiles",true).apply();requestPermissions(new String[]{Manifest.permission.READ_EXTERNAL_STORAGE},39);}
      else startActivityForResult(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.parse("package:"+getPackageName())),ACCESS_FILES_SETTINGS);
    }catch(Exception e){pendingAccess=0;Toast.makeText(this,"Open Android Settings → Apps → Guard to manage file access.",Toast.LENGTH_LONG).show();}
  }
  void openAlertSettings(int action){
    pendingAccess=action;
    try{
      if(Build.VERSION.SDK_INT>=33&&checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED&&(!getPreferences(0).getBoolean("askedAlerts",false)||shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS))){
        getPreferences(0).edit().putBoolean("askedAlerts",true).apply();requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},40);
      }else startActivityForResult(new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE,getPackageName()),ACCESS_ALERT_SETTINGS);
    }catch(Exception e){pendingAccess=0;Toast.makeText(this,"Open Android Settings → Apps → Guard → Notifications.",Toast.LENGTH_LONG).show();}
  }
  @Override public void onRequestPermissionsResult(int request,String[] permissions,int[] grants){
    super.onRequestPermissionsResult(request,permissions,grants);
    if(request==39||request==40)resumeAccess(request==40);
  }
  void resumeAccess(boolean fromAlerts){
    final int action=pendingAccess;pendingAccess=0;refreshAccess();
    if(action==0||isFinishing()||isDestroyed()||active)return;
    // Permission return never starts monitoring or scanning on its own:
    // these entry points show the final explicit confirmation.
    if(!hasStorage()){Toast.makeText(this,"File access is still off. Quick app scan remains available.",Toast.LENGTH_LONG).show();return;}
    if(action==ACCESS_SCAN){fullScan();return;}
    if(action==ACCESS_PROTECT){
      if(fromAlerts&&!ProtectionService.notificationsEnabled(this)){Toast.makeText(this,"Alerts are still disabled. Protection has not started.",Toast.LENGTH_LONG).show();return;}
      startDeviceProtection();
    }
  }
  void requestFileAccessFor(int action){
    new AlertDialog.Builder(this).setTitle("Allow file access")
      .setMessage("Android requires "+(Build.VERSION.SDK_INT>=30?"‘Allow access to manage all files’":"storage permission")+" for "+(action==ACCESS_SCAN?"a full scan":"live protection")+". This permission does not unlock other apps’ private data. Your files stay on this device. Quick app scan works without this permission.")
      .setPositiveButton("Open file settings",(d,i)->openFileSettings(action))
      .setNeutralButton("Quick app scan",(d,i)->{nav(1);quickScan();})
      .setNegativeButton("Not now",null).show();
  }
  android.content.SharedPreferences protectionPrefs(){return getSharedPreferences("protection",MODE_PRIVATE);}
  void showProtection(){nav(2);}
  void startDeviceProtection(){
    if(ProtectionService.running){stopService(new Intent(this,ProtectionService.class));purgeSwitch.setChecked(false);scrolls.get(2).scrollTo(0,0);refreshDashboard();return;}
    if(active){Toast.makeText(this,"Finish the current inspection first.",Toast.LENGTH_SHORT).show();return;}
    if(!hasStorage()){requestFileAccessFor(ACCESS_PROTECT);return;}
    if(!ProtectionService.notificationsEnabled(this)){
      new AlertDialog.Builder(this).setTitle("Allow protection alerts").setMessage("Live protection needs a visible monitoring notification and a threat alert channel. Enable both in Android settings. No notifications are required for an on-demand scan.").setPositiveButton("Open notification settings",(d,i)->openAlertSettings(ACCESS_PROTECT)).setNegativeButton("Not now",null).show();return;
    }
    final boolean quarantine=quarantineSwitch.isChecked(),purge=false;
    String response=quarantine?"Guard will isolate eligible files in ordinary personal folders where an atomic, safe quarantine is possible. "+(purge?"WARNING: exact confirmed trusted matches may be permanently erased after verified quarantine. There is no recovery. ":"Suspected files remain quarantined for your review. "):"Review-only mode: no files moved or erased. ";
    new AlertDialog.Builder(this).setTitle("Turn on live device protection?").setMessage("Guard monitors all available readable shared storage volumes and visible APKs. Coverage is bounded by Android permissions, file sizes and watcher limits; periodic inspection revisits other directories. Private and system files are excluded. A visible notification stays active. "+response)
      .setPositiveButton("Turn on",(d,i)->{try{protectionPrefs().edit().putBoolean("quarantine",quarantine).apply();Intent service=new Intent(this,ProtectionService.class).setAction(ProtectionService.START).putExtra("quarantine",quarantine).putExtra("purgeConfirmed",purge);startForegroundService(service);purgeSwitch.setChecked(false);scrolls.get(2).scrollTo(0,0);}catch(Exception e){Toast.makeText(this,"Cannot start: "+e.getMessage(),Toast.LENGTH_LONG).show();}}).setNegativeButton("Cancel",null).show();
  }
  void showQuarantine(){List<QuarantineStore.Entry> entries=new QuarantineStore(this).list();if(entries.isEmpty()){new AlertDialog.Builder(this).setTitle("Quarantine").setMessage("No recoverable items on available storage volumes.").setPositiveButton("Close",null).show();return;}String[] labels=new String[entries.size()];for(int i=0;i<entries.size();i++){QuarantineStore.Entry e=entries.get(i);labels[i]=new File(e.original).getName()+" • "+(e.confirmed?"Known signature":"Review required");}new AlertDialog.Builder(this).setTitle("Recoverable quarantine").setItems(labels,(d,i)->quarantineActions(entries.get(i))).setNegativeButton("Close",null).show();}
  void quarantineActions(QuarantineStore.Entry e){new AlertDialog.Builder(this).setTitle(new File(e.original).getName()).setMessage(e.reason+"\nSHA-256 "+e.hash+"\nQuarantined copies cannot be automatically opened. Delete only when sure, or restore a copy to a location you explicitly choose.").setNeutralButton("Restore copy",(d,i)->{new AlertDialog.Builder(this).setTitle("Restore potentially unsafe file?").setMessage("A copy will be written to your chosen destination and verified. Quarantined original remains; do not execute or open the restored file unless you have checked it.").setPositiveButton("Choose destination",(a,b)->{pendingRestore=e;Intent dest=new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("application/octet-stream").addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,new File(e.original).getName()+".restored");startActivityForResult(dest,RESTORE_COPY);}).setNegativeButton("Cancel",null).show();}).setPositiveButton("Delete permanently",(d,i)->new AlertDialog.Builder(this).setTitle("Permanently erase quarantine item?").setMessage("This removes the recoverable quarantined copy. It cannot be undone. Guard will verify its identity first.").setPositiveButton("Delete",(a,b)->start("Quarantine erasure",()->{new QuarantineStore(this).erase(e);finding("DELETED","Verified quarantined copy permanently removed");})).setNegativeButton("Cancel",null).show()).setNegativeButton("Back",null).show();}
  void fullScan(){if(active)return;nav(1);if(!hasStorage()){requestFileAccessFor(ACCESS_SCAN);return;}new AlertDialog.Builder(this).setTitle("Start full device scan?").setMessage("All readable shared internal and removable media, visible installed APKs, and app privacy metadata will be inspected. Android/private directories and unlisted volumes remain excluded. A large device may take time. Cancel at any point.").setPositiveButton("Start scan",(d,i)->start("Full device scan",()->{scanPackages();audit();scanSharedStorage();})).setNegativeButton("Cancel",null).show();}
  void quickScan(){start("Quick app scan",()->{scanPackages();audit();});}
  void scanSharedStorage(){if(stop.get())return;if(!hasStorage()){skipped++;finding("INCOMPLETE","Shared storage access was revoked; no filesystem traversal performed.");return;}
    Set<Path> roots=new LinkedHashSet<>();File primary=Environment.getExternalStorageDirectory();if(primary!=null)roots.add(primary.toPath());
    if(Build.VERSION.SDK_INT>=30){StorageManager manager=getSystemService(StorageManager.class);if(manager!=null)for(StorageVolume volume:manager.getStorageVolumes()){File root=volume.getDirectory();String state=volume.getState();if(root!=null&&(Environment.MEDIA_MOUNTED.equals(state)||Environment.MEDIA_MOUNTED_READ_ONLY.equals(state)))roots.add(root.toPath());else{skipped++;finding("UNAVAILABLE STORAGE","A volume is unmounted or unavailable to Android.");}}}
    else{for(File dir:getExternalFilesDirs(null))if(dir!=null){File p=dir;for(int n=0;n<4&&p!=null;n++)p=p.getParentFile();if(p!=null)roots.add(p.toPath());}}
    finding("SCAN SCOPE","Inspecting "+roots.size()+" visible shared storage root candidates. Android/data, Android/obb, system and other apps’ private files excluded.");
    StorageSweep.Totals total=StorageSweep.scan(roots,stop,StorageSweep.DEFAULT_OBJECTS,StorageSweep.DEFAULT_BYTES,new StorageSweep.Visitor(){public void scan(Path file,InputStream in){scanInput(in,"Shared storage / "+file.getFileName());}public void skip(String reason){skipped++;if(skipped<=20)finding("SKIPPED",reason);else progress(false);}});
    if(total.roots==0){skipped++;finding("INCOMPLETE","No readable shared storage volumes were opened.");}if(total.limited){skipped++;finding("INCOMPLETE","Safety budget reached; use Custom Scan for the remaining files.");}finding("STORAGE SUMMARY",total.roots+" shared volumes • "+total.objects+" objects visited • "+formatBytes(total.bytes)+" read • "+total.skipped+" excluded or inaccessible. This is not a scan of all physical partitions or private app folders.");}
  static String formatBytes(long b){if(b>=1L<<30)return String.format(Locale.US,"%.1f GiB",b/(double)(1L<<30));if(b>=1L<<20)return String.format(Locale.US,"%.1f MiB",b/(double)(1L<<20));if(b>=1024)return String.format(Locale.US,"%.1f KiB",b/1024.0);return b+" B";}
  TextView metric(LinearLayout row,String name){LinearLayout item=column();item.setGravity(Gravity.CENTER);item.setPadding(dp(2),dp(10),dp(2),dp(10));item.setBackgroundColor(BG);LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(0,-2,1);lp.leftMargin=dp(2);lp.rightMargin=dp(2);row.addView(item,lp);TextView value=text(item,"0",19,WHITE);value.setGravity(Gravity.CENTER);value.setTypeface(android.graphics.Typeface.create("sans-serif-medium",0));TextView tag=text(item,name,11,MUTED);tag.setGravity(Gravity.CENTER);tag.setPadding(0,0,0,0);return value;}
  void progress(boolean force){long now=SystemClock.elapsedRealtime();if(!force&&now-lastProgress<250)return;lastProgress=now;final int a=examined,b=hits,c=review,d=skipped+errors,e=appsReviewed;final long size=bytes+workingBytes;runOnUiThread(()->{metricFiles.setText(String.valueOf(a));metricFinds.setText(String.valueOf(b));metricReview.setText(String.valueOf(c));metricSkipped.setText(String.valueOf(d));counters.setText(formatBytes(size)+" read  •  "+e+" apps reviewed");});}
  void start(String label,Job job){if(active){Toast.makeText(this,"Another inspection is active",Toast.LENGTH_SHORT).show();return;}
    nav(1);active=true;ProtectionService.manualBusy=true;stop.set(false);examined=hits=review=errors=skipped=appsReviewed=0;bytes=workingBytes=lastProgress=0;findingsOmitted=false;queuedFindings=0;progress(true);fileLabel.setText("Preparing…");results.removeAllViews();text(results,label,17,WHITE);status.setText(label+" in progress");refreshDashboard();spinner.setVisibility(View.VISIBLE);cancel.setEnabled(true);
    worker.execute(()->{try{job.run();}catch(Exception e){if(!stop.get()){errors++;finding("INCOMPLETE",e.getMessage()==null?e.getClass().getSimpleName():e.getMessage());}}finally{
      String summary=(stop.get()?"Cancelled":errors+skipped>0?"Finished with exclusions":"Finished")+" • "+examined+" files | "+appsReviewed+" apps reviewed | "+hits+" matches | "+review+" review | "+(errors+skipped)+" skipped/unavailable";progress(true);
      runOnUiThread(()->{active=false;ProtectionService.manualBusy=false;spinner.setVisibility(View.GONE);cancel.setEnabled(false);status.setText(summary);refreshDashboard();refreshDefs();fileLabel.setText(stop.get()?"Stopped by user":"Inspection complete");
      String prev=getPreferences(0).getString("history","");String current=new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm",Locale.US).format(new Date())+" — "+label+" — "+summary;
      String joined=current+"\n"+prev;if(joined.length()>6000)joined=joined.substring(0,6000);getPreferences(0).edit().putString("history",joined).apply();refreshDashboard();});}});
  }
  void finding(String state,String desc){finding(state,desc,null);}
  void finding(String state,String desc,String reviewHashValue){if(state.equals("NO MATCH")||state.equals("INVENTORY")){progress(false);return;}if(queuedFindings++>=150){if(queuedFindings==151)runOnUiThread(()->text(results,"Evidence display capped at 150. All remaining results are counted.",13,MUTED));progress(false);return;}runOnUiThread(()->{if(results.getChildCount()<151){LinearLayout item=column();item.setPadding(dp(10),dp(8),dp(10),dp(8));item.setBackground(surface(GuardUi.INSET,12,GuardUi.BORDER));LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.topMargin=dp(8);results.addView(item,lp);int color=state.equals("HASH MATCH")?RED:(state.equals("REVIEW")||state.equals("LOCAL REVIEW")||state.equals("IMPORTED REVIEW"))||state.contains("ADVISORY")||state.equals("SKIPPED")?0xffffc080:0xffb8d7e5;TextView severity=text(item,state,12,color);severity.setTypeface(android.graphics.Typeface.create("sans-serif-medium",0));TextView detail=text(item,desc,13,WHITE);detail.setTextIsSelectable(true);if(ReviewedIntel.eligible(reviewHashValue))button(item,"Review exact fingerprint",()->reviewHash(reviewHashValue));}else if(!findingsOmitted){findingsOmitted=true;text(results,"Display limit reached. Totals still include all remaining inspected files.",13,MUTED);} });progress(false);}
  void scanInput(InputStream f,String name){try(InputStream in=f){if(stop.get())return;if(in==null)throw new IOException("Cannot open file");if(SystemClock.elapsedRealtime()-lastProgress>=250)runOnUiThread(()->fileLabel.setText(name));workingBytes=0;ScanEngine.Result r=ScanEngine.reviewed(ScanEngine.scan(in,name,definitions,stop,n->{workingBytes=n;progress(false);}),reviewClaims);workingBytes=0;examined++;bytes+=r.bytes;if(r.status.equals("HASH MATCH")||r.status.equals("TEST SIGNATURE"))hits++;else if(r.status.equals("REVIEW")||r.status.equals("LOCAL REVIEW")||r.status.equals("IMPORTED REVIEW"))review++;finding(r.status,name+"\n"+r.type+" • "+formatBytes(r.bytes)+"\nSHA-256 "+r.sha256+"\n"+r.reason,(r.status.equals("HASH MATCH")||r.status.equals("REVIEW")||r.status.equals("LOCAL REVIEW")||r.status.equals("IMPORTED REVIEW"))?r.sha256:null);}catch(InterruptedIOException e){bytes+=workingBytes;workingBytes=0;if(!stop.get()){errors++;finding("UNAVAILABLE",name+" • interrupted");}}catch(Exception e){bytes+=workingBytes;workingBytes=0;errors++;finding("UNAVAILABLE",name+" • "+e.getClass().getSimpleName());}finally{progress(false);}}
  String name(Uri u){try(Cursor c=getContentResolver().query(u,new String[]{OpenableColumns.DISPLAY_NAME},null,null,null)){if(c!=null&&c.moveToFirst())return c.getString(0);}catch(Exception ignored){}return u.getLastPathSegment()==null?"Selected file":u.getLastPathSegment();}
  void scanUri(Uri u){try{scanInput(getContentResolver().openInputStream(u),name(u));}catch(Exception e){errors++;finding("UNAVAILABLE",name(u)+" • "+e.getClass().getSimpleName());}}
  void scanTree(Uri tree)throws Exception {
    Deque<String> q=new ArrayDeque<>();Set<String> seen=new HashSet<>();q.add(DocumentsContract.getTreeDocumentId(tree));int objects=0;
    while(!q.isEmpty()&&!stop.get()&&objects<LIMIT){String parent=q.removeFirst();if(!seen.add(parent))continue;
      Uri children=DocumentsContract.buildChildDocumentsUriUsingTree(tree,parent);
      try(Cursor c=getContentResolver().query(children,new String[]{DocumentsContract.Document.COLUMN_DOCUMENT_ID,DocumentsContract.Document.COLUMN_DISPLAY_NAME,DocumentsContract.Document.COLUMN_MIME_TYPE},null,null,null)){
        if(c==null){errors++;finding("UNAVAILABLE","Folder provider returned no listing");continue;}
        while(c.moveToNext()&&!stop.get()&&objects++<LIMIT){String id=c.getString(0),n=c.getString(1),mime=c.getString(2);if(DocumentsContract.Document.MIME_TYPE_DIR.equals(mime))q.add(id);else{try{scanInput(getContentResolver().openInputStream(DocumentsContract.buildDocumentUriUsingTree(tree,id)),n);}catch(Exception e){errors++;finding("UNAVAILABLE",n+" • "+e.getClass().getSimpleName());}}}
      }catch(Exception e){errors++;finding("UNAVAILABLE","Folder could not be enumerated: "+e.getClass().getSimpleName());}
    }
    if(objects>=LIMIT||!q.isEmpty()&&!stop.get()){errors++;finding("INCOMPLETE","5,000-object safety cap reached; select a smaller folder.");}
  }
  void importDefs(Uri u)throws Exception {
    byte[] buf=new byte[32768];ByteArrayOutputStream out=new ByteArrayOutputStream();
    try(InputStream s=getContentResolver().openInputStream(u)){if(s==null)throw new IOException("Cannot open list");int n;while((n=s.read(buf))!=-1){if(stop.get())return;if(out.size()+n>12000000)throw new IOException("Definitions exceed 12 MB");out.write(buf,0,n);}}
    Map<String,String> validated=ScanEngine.parseDefinitions(new ByteArrayInputStream(out.toByteArray()));
    if(stop.get())return;
    android.util.AtomicFile file=new android.util.AtomicFile(new File(getFilesDir(),"definitions.txt"));FileOutputStream stream=null;try{stream=file.startWrite();stream.write(out.toByteArray());file.finishWrite(stream);}catch(Exception e){if(stream!=null)file.failWrite(stream);throw e;}
    useDefinitions(validated);finding("IMPORTED",validated.size()+" SHA-256 indicators validated and stored privately. Source trust is your responsibility.");
  }
  void scanPackages(){PackageManager pm=getPackageManager();List<ApplicationInfo> list=pm.getInstalledApplications(0);for(ApplicationInfo a:list){if(stop.get())break;String label=String.valueOf(a.loadLabel(pm));List<String> paths=new ArrayList<>();if(a.sourceDir!=null)paths.add(a.sourceDir);if(a.splitSourceDirs!=null)Collections.addAll(paths,a.splitSourceDirs);for(String p:paths){if(stop.get())break;try{scanInput(new FileInputStream(p),label+" ("+a.packageName+") / "+new File(p).getName());}catch(Exception e){errors++;finding("UNAVAILABLE",label+" APK not readable");}}}}
  static final Set<String> SENSITIVE=new HashSet<>(Arrays.asList("android.permission.CAMERA","android.permission.RECORD_AUDIO","android.permission.ACCESS_FINE_LOCATION","android.permission.ACCESS_COARSE_LOCATION","android.permission.ACCESS_BACKGROUND_LOCATION","android.permission.READ_CONTACTS","android.permission.READ_SMS","android.permission.READ_CALL_LOG","android.permission.READ_PHONE_STATE","android.permission.READ_CALENDAR","android.permission.BLUETOOTH_CONNECT","android.permission.POST_NOTIFICATIONS","android.permission.MANAGE_EXTERNAL_STORAGE"));
  void audit(){Map<String,String> packageAdvisories=feeds.entries("meta-apps");PackageManager pm=getPackageManager();List<PackageInfo> list=pm.getInstalledPackages(PackageManager.GET_PERMISSIONS|(Build.VERSION.SDK_INT>=28?PackageManager.GET_SIGNING_CERTIFICATES:PackageManager.GET_SIGNATURES));for(PackageInfo p:list){if(stop.get())break;appsReviewed++;List<String> granted=new ArrayList<>();String[] perms=p.requestedPermissions;int[] flags=p.requestedPermissionsFlags;if(perms!=null&&flags!=null)for(int j=0;j<perms.length&&j<flags.length;j++)if(SENSITIVE.contains(perms[j])&&(flags[j]&PackageInfo.REQUESTED_PERMISSION_GRANTED)!=0)granted.add(perms[j].substring(perms[j].lastIndexOf('.')+1));String label=p.applicationInfo==null?p.packageName:String.valueOf(p.applicationInfo.loadLabel(pm));String signer="Not exposed";try{android.content.pm.Signature[] signatures=Build.VERSION.SDK_INT>=28&&p.signingInfo!=null?p.signingInfo.getApkContentsSigners():p.signatures;if(signatures!=null&&signatures.length>0){byte[] digest=MessageDigest.getInstance("SHA-256").digest(signatures[0].toByteArray());StringBuilder sb=new StringBuilder();for(byte b:digest)sb.append(String.format(Locale.ROOT,"%02x",b&255));signer=sb.toString();}}catch(Exception ignored){}
    boolean flagged=packageAdvisories.containsKey(p.packageName);if(!granted.isEmpty()||flagged)review++;finding(flagged?"PACKAGE ADVISORY":granted.isEmpty()?"INVENTORY":"PERMISSION REVIEW",(flagged?"Historical Meta mobile-app package name match — verify app identity; not proof of malware.\n":"")+label+" ("+p.packageName+")\nVersion "+p.versionName+"\nGranted sensitive permissions: "+(granted.isEmpty()?"none in audited set":String.join(", ",granted))+"\nSigner SHA-256: "+signer+"\nPermission grants and signing identity are not malware verdicts.");}}
  @Override public void onBackPressed(){if(page!=0)nav(0);else super.onBackPressed();}
  @Override protected void onDestroy(){super.onDestroy();stop.set(true);ProtectionService.manualBusy=false;liveHandler.removeCallbacks(liveRefresh);if(networkPanel!=null)networkPanel.close();worker.shutdownNow();}
}
