package org.threatintercept.guard;

import android.app.Activity;
import android.app.AppOpsManager;
import android.app.usage.NetworkStats;
import android.app.usage.NetworkStatsManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.TrafficStats;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import java.text.DateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Local, explicitly enabled OS network counters. No VPN, packet capture, DNS requests or upload. */
final class NetworkPanel implements AutoCloseable {
    private static final int CARD=GuardUi.CARD, WHITE=GuardUi.WHITE, MUTED=GuardUi.MUTED, BORDER=GuardUi.BORDER,
            TEAL=GuardUi.GREEN, BLUE=0xff9bbcff, AMBER=GuardUi.AMBER, ACCENT=GuardUi.RED;
    private static final long SAMPLE_MS=2000L, DAY=86_400_000L, HISTORY_COOLDOWN_MS=30_000L;
    private static final int MAX_BUCKETS=4096, MAX_UID_ROWS=8;
    private final Activity a;
    private final WebCheckPanel web;
    private final Handler main=new Handler(Looper.getMainLooper());
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final TextView session,rxRate,txRate,counters,serviceStatus,serviceCounters,link,linkDetails,usageStatus,wifi,cell,historyStamp,appsNotice;
    private final Button toggle,usageAccess,refresh;
    private final LinearLayout appRows;
    private final TrafficChart chart;
    private boolean visible=false, monitoring=false, closed=false, reading=false;
    private long prevRx=-1, prevTx=-1, prevTime=0, lastHistory=-HISTORY_COOLDOWN_MS;
    private final Runnable tick=new Runnable() {
        public void run() {
            if (closed || !visible) return;
            updateServiceTraffic();
            if(monitoring)updateLive();
            main.postDelayed(this,SAMPLE_MS);
        }
    };

    NetworkPanel(Activity activity,LinearLayout parent) {
        a=activity;
        TextView title=label(parent,"Network",28,WHITE,true);
        title.setPadding(0,dp(2),0,dp(4));
        TextView subtitle=label(parent,"Incoming and outgoing traffic, connection details and app usage.",14,MUTED,false);
        subtitle.setPadding(0,0,0,dp(14));

        LinearLayout webCard=panel(parent,"WEB PROTECTION",TEAL);
        label(webCard,"Check a suspicious link",19,WHITE,true);
        label(webCard,"Checks the domain locally against CERT Polska’s warning list without opening the website. May miss threats. This does not intercept device traffic or replace Private DNS or VPN.",13,MUTED,false);
        android.widget.EditText address=new android.widget.EditText(a);
        address.setTextColor(WHITE);address.setHintTextColor(MUTED);address.setHint("Paste a URL or domain");address.setSingleLine(true);address.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_VARIATION_URI);
        address.setBackground(GuardUi.surface(a,GuardUi.INSET,12,BORDER));address.setPadding(dp(13),dp(10),dp(13),dp(10));address.setMinHeight(dp(52));address.setTextSize(15);
        address.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_DONE);
        address.setOnEditorActionListener((v,action,event)->{
            if(action==android.view.inputmethod.EditorInfo.IME_ACTION_DONE){
                android.view.inputmethod.InputMethodManager ime=(android.view.inputmethod.InputMethodManager)a.getSystemService(Context.INPUT_METHOD_SERVICE);
                if(ime!=null)ime.hideSoftInputFromWindow(v.getWindowToken(),0);
            }
            return false;
        });
        webCard.addView(address,new LinearLayout.LayoutParams(-1,-2));
        TextView webStatus=label(webCard,"Loading local list…",14,WHITE,true);
        web=new WebCheckPanel(a,webStatus,address);
        button(webCard,"Check link without visiting",true,web::check);
        button(webCard,"Refresh threat list",false,web::refresh);
        TextView auto=label(webCard,web.autoStatus(),13,MUTED,false);
        button(webCard,"Toggle daily refresh (Wi-Fi / unmetered)",false,()->{web.toggleAuto();auto.setText(web.autoStatus());});
        label(webCard,"Share a suspicious URL from any app to Guard to check it without visiting.",13,MUTED,false);
        label(webCard,"Live blocking: use a compatible Browser Guard extension. Android Firefox support is not verified. Guard does not provide Android-wide web blocking in this version.",13,MUTED,false);
        button(webCard,"Browser Guard downloads",false,web::openBrowserGuard);
        LinearLayout live=panel(parent,"DEVICE TRAFFIC",TEAL);
        session=label(live,"Not monitoring",14,AMBER,true);
        LinearLayout rates=new LinearLayout(a);
        live.addView(rates,new LinearLayout.LayoutParams(-1,-2));
        LinearLayout down=metric(rates,"RECEIVED  ↓",TEAL);
        rxRate=label(down,"—",24,WHITE,true);
        LinearLayout up=metric(rates,"SENT  ↑",BLUE);
        txRate=label(up,"—",24,WHITE,true);
        chart=new TrafficChart(a);
        live.addView(chart,new LinearLayout.LayoutParams(-1,dp(76)));
        counters=label(live,"Start a local monitoring session to see device counters.",13,MUTED,false);
        toggle=button(live,"Start monitoring",true,()->setMonitoring(!monitoring));
        label(live,"Samples Android's all-interface totals every 2 seconds while this screen is open. VPN/interface accounting may overlap. No packet contents are read.",12,MUTED,false);

        LinearLayout service=panel(parent,"BACKGROUND PROTECTION TRAFFIC",TEAL);
        serviceStatus=label(service,"Protection not running",14,AMBER,true);
        serviceCounters=label(service,"—",19,WHITE,true);
        label(service,"While live protection runs, Guard collects aggregate Android traffic counters in the background. These are session totals, not threat verdicts, firewall rules or individual connections.",12,MUTED,false);

        LinearLayout connection=panel(parent,"CONNECTION",BLUE);
        link=label(connection,"Not sampled",19,WHITE,true);
        linkDetails=label(connection,"Connection information is read locally when monitoring is on.",13,MUTED,false);
        label(connection,"Reports the app-visible default route. A VPN or private DNS indicator is not a security verdict.",12,MUTED,false);

        LinearLayout history=panel(parent,"NETWORK HISTORY",AMBER);
        usageStatus=label(history,"Usage Access required for other apps' data usage.",14,MUTED,false);
        usageAccess=button(history,"Open Usage Access",false,this::openUsageAccess);
        refresh=button(history,"Read last 24 hours",false,this::readHistory);
        historyStamp=label(history,"No history requested.",12,MUTED,false);
        wifi=label(history,"Wi-Fi  •  Not queried",15,WHITE,true);
        cell=label(history,"Mobile  •  Not queried",15,WHITE,true);
        label(history,"Historical totals come from Android accounting. Buckets can be hours wide; recent activity may not yet be counted.",12,MUTED,false);

        LinearLayout apps=panel(parent,"TOP APP / UID USAGE",TEAL);
        appsNotice=label(apps,"Read history to show the highest-usage visible groups.",13,MUTED,false);
        appRows=column();
        apps.addView(appRows,new LinearLayout.LayoutParams(-1,-2));
        label(apps,"Apps sharing a UID are shown as a single group. System, removed and restricted UIDs may not map to visible apps. Totals can differ from device-wide usage.",12,MUTED,false);

        LinearLayout bounds=panel(parent,"PRIVACY & COVERAGE",MUTED);
        label(bounds,"Local monitoring only",16,WHITE,true);
        label(bounds,"Guard does not send telemetry or collect URLs, IP destinations, credentials or packet payloads. Counters do not identify malware, block connections, or inspect encrypted traffic. A dedicated, user-approved local VPN would be needed for deeper traffic inspection.",13,MUTED,false);
        checkUsageAccess();
    }

    private int dp(float x) { return (int)(x*a.getResources().getDisplayMetrics().density+.5f); }
    private LinearLayout column() { LinearLayout l=new LinearLayout(a); l.setOrientation(LinearLayout.VERTICAL); return l; }
    private GradientDrawable surface(int color,int radius,int border) {
        GradientDrawable g=new GradientDrawable();g.setColor(color);g.setCornerRadius(dp(radius));if(border!=0)g.setStroke(dp(1),border);return g;
    }
    private LinearLayout panel(LinearLayout parent,String name,int color) {
        LinearLayout l=column();l.setBackground(GuardUi.surface(a,CARD,18,BORDER));l.setPadding(dp(16),dp(15),dp(16),dp(16));
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.bottomMargin=dp(12);parent.addView(l,p);
        TextView cap=label(l,name,11,color,true);cap.setLetterSpacing(.10f);if(Build.VERSION.SDK_INT>=28)cap.setAccessibilityHeading(true);cap.setPadding(0,0,0,dp(8));return l;
    }
    private TextView label(LinearLayout parent,String val,int size,int color,boolean bold) {
        TextView v=new TextView(a);v.setText(val);v.setTextSize(size);v.setTextColor(color);v.setLineSpacing(dp(2),1f);
        v.setTypeface(Typeface.create(bold?"sans-serif-medium":"sans-serif",Typeface.NORMAL));v.setPadding(0,dp(3),0,dp(5));
        parent.addView(v,new LinearLayout.LayoutParams(-1,-2));return v;
    }
    private LinearLayout metric(LinearLayout row,String name,int color) {
        LinearLayout l=column();l.setPadding(dp(10),dp(8),dp(10),dp(8));l.setBackground(GuardUi.surface(a,GuardUi.INSET,12,0));
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(0,-2,1);p.setMargins(0,dp(4),dp(5),dp(8));row.addView(l,p);
        label(l,name,11,color,true);return l;
    }
    private Button button(LinearLayout parent,String text,boolean primary,Runnable action) {
        Button b=GuardUi.button(a,text,primary,action);LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);
        p.topMargin=dp(8);parent.addView(b,p);return b;
    }

    /** Called from the containing Activity's navigation and pause/resume hooks. */
    void setVisible(boolean value) {
        if (closed || visible==value) return;
        visible=value;main.removeCallbacks(tick);resetBaseline();
        if (visible) { checkUsageAccess();updateServiceTraffic();main.post(tick); }
        else if(monitoring) { session.setText("Paused while screen is closed");rxRate.setText("—");txRate.setText("—"); }
    }
    private void setMonitoring(boolean value) {
        monitoring=value;main.removeCallbacks(tick);resetBaseline();chart.clear();
        toggle.setText(value?"Pause monitoring":"Start monitoring");
        session.setText(value?"Waiting for first sample":"Not monitoring");session.setTextColor(value?TEAL:AMBER);
        rxRate.setText("—");txRate.setText("—");
        if(visible)main.post(tick);
        if(!value) {counters.setText("Screen monitoring paused. No new rate samples are collected here.");
            link.setText("Not sampled");linkDetails.setText("Start monitoring to refresh connection information.");}
    }
    private void updateServiceTraffic() {
        boolean running=ProtectionService.running;
        long r=ProtectionService.sessionRx,t=ProtectionService.sessionTx;
        if(!running){
            serviceStatus.setText("Protection not running");
            serviceStatus.setTextColor(AMBER);
            serviceCounters.setText("—");
        } else if(r<0||t<0){
            serviceStatus.setText("Waiting for valid Android counters");
            serviceStatus.setTextColor(AMBER);
            serviceCounters.setText("—");
        } else {
            serviceStatus.setText("Background counters active");
            serviceStatus.setTextColor(TEAL);
            serviceCounters.setText("↓ "+bytes(r)+"   ↑ "+bytes(t));
        }
    }
    private void resetBaseline(){prevRx=-1;prevTx=-1;prevTime=0;}
    private void updateLive() {
        long r=TrafficStats.getTotalRxBytes(), t=TrafficStats.getTotalTxBytes(), now=SystemClock.elapsedRealtime();
        if(r<0||t<0){
            session.setText("Device traffic counters unavailable");session.setTextColor(AMBER);rxRate.setText("—");txRate.setText("—");
            counters.setText("Android or this device does not expose both counters.");resetBaseline();
        } else {
            session.setText("Monitoring this screen");session.setTextColor(TEAL);
            if(prevTime>0&&prevRx>=0&&prevTx>=0&&now>prevTime&&r>=prevRx&&t>=prevTx){
                double secs=(now-prevTime)/1000d, down=(r-prevRx)/secs, up=(t-prevTx)/secs;
                rxRate.setText(rate(down));txRate.setText(rate(up));chart.add(down,up);
            } else {
                rxRate.setText("—");txRate.setText("—");
            }
            counters.setText("OS counters since boot  ↓ "+bytes(r)+"   ↑ "+bytes(t));
            prevRx=r;prevTx=t;prevTime=now;
        }
        updateLink();
    }
    private void updateLink(){
        try{
            ConnectivityManager cm=(ConnectivityManager)a.getSystemService(Context.CONNECTIVITY_SERVICE);
            if(cm==null)throw new IllegalStateException();
            Network n=cm.getActiveNetwork();
            if(n==null){link.setText("No app-visible default network");linkDetails.setText("No active default route is exposed to Guard.");return;}
            NetworkCapabilities c=cm.getNetworkCapabilities(n);
            LinkProperties p=cm.getLinkProperties(n);
            if(c==null){link.setText("Connection unavailable");linkDetails.setText("Android did not expose current capabilities.");return;}
            ArrayList<String> types=new ArrayList<>();
            if(c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI))types.add("Wi-Fi");
            if(c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR))types.add("Mobile");
            if(c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))types.add("Ethernet");
            if(c.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH))types.add("Bluetooth");
            if(c.hasTransport(NetworkCapabilities.TRANSPORT_VPN))types.add("VPN");
            link.setText(types.isEmpty()?"Other network":android.text.TextUtils.join(" + ",types));
            StringBuilder d=new StringBuilder(c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)?"Internet validated by Android":"Internet not validated by Android");
            d.append("  •  ").append(c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)?"Unmetered":"Metered / unknown");
            if(c.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL))d.append("\nCaptive portal reported");
            d.append("\nVPN on default route: ").append(c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)?"Yes":"Not reported");
            if(p!=null){
                int v4=0,v6=0;for(RouteInfo route:p.getRoutes())if(route.isDefaultRoute()){if(route.getDestination().getAddress() instanceof java.net.Inet6Address)v6++;else v4++;}
                d.append("\nDefault routes: IPv4 ").append(v4).append("  ·  IPv6 ").append(v6);
                d.append("\nDNS resolvers reported: ").append(p.getDnsServers().size());
                if(Build.VERSION.SDK_INT>=28)d.append("\nAndroid Private DNS: ").append(p.isPrivateDnsActive()?"Active":"Not reported active");
                else d.append("\nAndroid Private DNS status unavailable");
            } else d.append("\nRoute / DNS details unavailable");
            linkDetails.setText(d);
        }catch(RuntimeException e){link.setText("Connection details unavailable");linkDetails.setText("Android restricted or could not return network information.");}
    }
    private boolean hasUsageAccess() {
        try {
            AppOpsManager m=(AppOpsManager)a.getSystemService(Context.APP_OPS_SERVICE);
            if(m==null)return false;
            int mode=Build.VERSION.SDK_INT>=29?m.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS,Process.myUid(),a.getPackageName()):
                    m.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS,Process.myUid(),a.getPackageName());
            return mode==AppOpsManager.MODE_ALLOWED;
        }catch(RuntimeException e){return false;}
    }
    private void checkUsageAccess(){
        boolean allowed=hasUsageAccess();
        usageStatus.setText(allowed?"Usage Access granted. Read history when ready.":"Usage Access not granted. Android requires your explicit permission for other apps' usage.");
        usageAccess.setText(allowed?"Manage Usage Access":"Open Usage Access");
        refresh.setEnabled(allowed&&!reading);
        if(!allowed){
            wifi.setText("Wi-Fi  •  Access not granted");cell.setText("Mobile  •  Access not granted");
            appRows.removeAllViews();appsNotice.setText("Other apps' history is not available.");
            historyStamp.setText("No history displayed without Usage Access.");
        }
    }
    private void openUsageAccess(){
        try{a.startActivity(new Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS));}
        catch(RuntimeException e){Toast.makeText(a,"Open Android Settings → Special app access → Usage access.",Toast.LENGTH_LONG).show();}
    }
    private static final class Usage {
        long rx=0, tx=0;
        void add(long r,long t){if(r>=0)rx=saturatingAdd(rx,r);if(t>=0)tx=saturatingAdd(tx,t);}
        long total(){return saturatingAdd(rx,tx);}
    }
    private static final class Report {
        Usage wifi,cell;boolean wifiApps,cellApps,incomplete;
        final Map<Integer,Usage[]> byUid=new HashMap<>();
        long end;
    }
    private static long saturatingAdd(long left,long right) {
        if(right<0)return left;
        return left>Long.MAX_VALUE-right?Long.MAX_VALUE:left+right;
    }
    private void readHistory() {
        if(!hasUsageAccess()){checkUsageAccess();return;}
        if(reading||closed)return;
        long elapsed=SystemClock.elapsedRealtime();
        if(elapsed-lastHistory<HISTORY_COOLDOWN_MS){Toast.makeText(a,"Android history is delayed; wait before refreshing again.",Toast.LENGTH_SHORT).show();return;}
        reading=true;lastHistory=elapsed;refresh.setEnabled(false);refresh.setText("Reading Android history…");
        historyStamp.setText("Reading a bounded 24-hour query locally.");
        worker.execute(()->{
            Report result=new Report();result.end=System.currentTimeMillis();long start=result.end-DAY;
            try{
                NetworkStatsManager sm=(NetworkStatsManager)a.getSystemService(Context.NETWORK_STATS_SERVICE);
                if(sm!=null){
                    result.wifi=deviceTotal(sm,ConnectivityManager.TYPE_WIFI,start,result.end);
                    result.wifiApps=uidTotals(sm,ConnectivityManager.TYPE_WIFI,0,start,result.end,result);
                    // Android 10+ documents null subscriber ID as the all-mobile-networks query.
                    if(Build.VERSION.SDK_INT>=29){
                        result.cell=deviceTotal(sm,ConnectivityManager.TYPE_MOBILE,start,result.end);
                        result.cellApps=uidTotals(sm,ConnectivityManager.TYPE_MOBILE,1,start,result.end,result);
                    }
                }
            }catch(RuntimeException ignored){result.incomplete=true;}
            main.post(()->{if(closed)return;reading=false;refresh.setText("Read last 24 hours");
                checkUsageAccess();if(!hasUsageAccess())return;display(result);});
        });
    }
    private static Usage deviceTotal(NetworkStatsManager sm,int type,long start,long end) {
        try{
            NetworkStats.Bucket b=sm.querySummaryForDevice(type,null,start,end);
            if(b==null||b.getRxBytes()<0||b.getTxBytes()<0)return null;
            Usage u=new Usage();u.add(b.getRxBytes(),b.getTxBytes());return u;
        }catch(Exception e){return null;}
    }
    private static boolean uidTotals(NetworkStatsManager sm,int type,int slot,long start,long end,Report r) {
        // Stage each transport first: a thrown or truncated query must not display partial rows as complete.
        Map<Integer,Usage> transport=new HashMap<>();
        try(NetworkStats stats=sm.querySummary(type,null,start,end)){
            if(stats==null)return false;
            NetworkStats.Bucket bucket=new NetworkStats.Bucket();int count=0;
            while(stats.hasNextBucket()){
                if(Thread.currentThread().isInterrupted())return false;
                if(++count>MAX_BUCKETS){r.incomplete=true;return false;}
                if(!stats.getNextBucket(bucket)){r.incomplete=true;return false;}
                if(bucket.getTag()!=NetworkStats.Bucket.TAG_NONE)continue;
                if(bucket.getRxBytes()<0||bucket.getTxBytes()<0){r.incomplete=true;return false;}
                Usage u=transport.get(bucket.getUid());
                if(u==null){u=new Usage();transport.put(bucket.getUid(),u);}
                u.add(bucket.getRxBytes(),bucket.getTxBytes());
            }
        }catch(Exception e){return false;}
        for(Map.Entry<Integer,Usage> e:transport.entrySet()){
            Usage[] u=r.byUid.get(e.getKey());if(u==null){u=new Usage[2];r.byUid.put(e.getKey(),u);}
            u[slot]=e.getValue();
        }
        return true;
    }
    private void display(Report r){
        wifi.setText(usageLine("Wi-Fi",r.wifi));
        cell.setText(Build.VERSION.SDK_INT<29?"Mobile  •  All-subscription history not supported here":usageLine("Mobile",r.cell));
        historyStamp.setText("OS history requested "+DateFormat.getDateTimeInstance(DateFormat.SHORT,DateFormat.SHORT).format(new Date(r.end))+
                (r.incomplete?"  •  Some queries incomplete":""));
        appRows.removeAllViews();
        if(!r.wifiApps&&!r.cellApps){appsNotice.setText("Per-app usage is unavailable or restricted by Android.");return;}
        String coverage=r.wifiApps&&r.cellApps?"Wi-Fi + mobile":r.wifiApps?"Wi-Fi only":"Mobile only";
        appsNotice.setText("Highest usage in available "+coverage+" history"+(r.incomplete?" (partial transport coverage).":"."));
        ArrayList<Map.Entry<Integer,Usage[]>> entries=new ArrayList<>(r.byUid.entrySet());
        Collections.sort(entries,(x,y)->Long.compare(combined(y.getValue()),combined(x.getValue())));
        int shown=0;for(Map.Entry<Integer,Usage[]> e:entries){
            if(combined(e.getValue())==0)continue;
            if(shown++==MAX_UID_ROWS)break;
            LinearLayout row=column();row.setBackground(surface(0xff101923,10,0));row.setPadding(dp(11),dp(9),dp(11),dp(9));
            LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.topMargin=dp(6);appRows.addView(row,p);
            label(row,uidLabel(e.getKey()),14,WHITE,true);
            Usage[] u=e.getValue();
            if(r.wifiApps)label(row,"Wi-Fi  ↓ "+bytes(u[0]==null?0:u[0].rx)+"   ↑ "+bytes(u[0]==null?0:u[0].tx),12,MUTED,false);
            if(r.cellApps)label(row,"Mobile  ↓ "+bytes(u[1]==null?0:u[1].rx)+"   ↑ "+bytes(u[1]==null?0:u[1].tx),12,MUTED,false);
        }
        if(shown==0)label(appRows,"No usage reported in the available buckets.",13,MUTED,false);
    }
    private static long combined(Usage[] u){return saturatingAdd(u[0]==null?0:u[0].total(),u[1]==null?0:u[1].total());}
    private String uidLabel(int uid){
        if(uid==NetworkStats.Bucket.UID_REMOVED)return "Removed apps (OS accounting)";
        if(uid==NetworkStats.Bucket.UID_TETHERING)return "Tethering (OS accounting)";
        if(uid<0)return "Other OS usage group "+uid;
        try{
            PackageManager pm=a.getPackageManager();String[] packages=pm.getPackagesForUid(uid);
            if(packages==null||packages.length==0)return "System / unavailable app group · UID "+uid;
            if(packages.length>1)return "Shared UID "+uid+" · "+packages.length+" visible packages";
            ApplicationInfo info=pm.getApplicationInfo(packages[0],0);
            CharSequence label=pm.getApplicationLabel(info);
            return label+"  ·  UID "+uid+"\n"+packages[0];
        }catch(Exception e){return "Unavailable app group · UID "+uid;}
    }
    private static String usageLine(String name,Usage u){return u==null?name+"  •  Unavailable / restricted":name+"  ↓ "+bytes(u.rx)+"   ↑ "+bytes(u.tx);}
    private static String bytes(long value){return size(value);}
    private static String rate(double value){return size(value)+"/s";}
    private static String size(double value){
        String[] units={"B","KiB","MiB","GiB","TiB"};int n=0;while(value>=1024&&n<units.length-1){value/=1024;n++;}
        return String.format(Locale.getDefault(),n==0?"%.0f %s":"%.1f %s",value,units[n]);
    }
    @Override public void close(){web.close();closed=true;visible=false;monitoring=false;main.removeCallbacksAndMessages(null);worker.shutdownNow();}
    /** Real recent samples, no synthetic trend. Empty until at least two measurements arrive. */
    private static final class TrafficChart extends View{
        private final Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);
        private final double[] down=new double[30],up=new double[30];
        private int count=0;
        TrafficChart(Context c){super(c);setContentDescription("Recent measured receive and send rates");}
        void clear(){count=0;invalidate();}
        void add(double d,double u){if(count==down.length){System.arraycopy(down,1,down,0,count-1);System.arraycopy(up,1,up,0,count-1);count--;}
            down[count]=d;up[count]=u;count++;invalidate();}
        @Override protected void onDraw(Canvas c) {
            super.onDraw(c);float w=getWidth(),h=getHeight(),pad=Math.min(8,h/8);if(w<=16||h<=16)return;
            p.setStyle(Paint.Style.STROKE);p.setStrokeWidth(1);p.setColor(0xff2b394b);
            for(int i=1;i<=3;i++){float y=pad+(h-2*pad)*i/4;c.drawLine(pad,y,w-pad,y,p);}
            if(count<2)return;double max=1;for(int i=0;i<count;i++)max=Math.max(max,Math.max(down[i],up[i]));
            draw(c,down,max,w,h,pad,TEAL);draw(c,up,max,w,h,pad,BLUE);
        }
        private void draw(Canvas c,double[] values,double max,float w,float h,float pad,int color){
            Path path=new Path();for(int i=0;i<count;i++){float x=pad+(w-2*pad)*i/(down.length-1),y=h-pad-(float)(values[i]/max)*(h-2*pad);
                if(i==0)path.moveTo(x,y);else path.lineTo(x,y);}
            p.setColor(color);p.setStyle(Paint.Style.STROKE);p.setStrokeWidth(3);p.setStrokeJoin(Paint.Join.ROUND);p.setStrokeCap(Paint.Cap.ROUND);c.drawPath(path,p);
        }
    }
}
