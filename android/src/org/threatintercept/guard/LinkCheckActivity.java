package org.threatintercept.guard;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.widget.*;
import android.view.Gravity;
import android.view.View;
import java.util.concurrent.*;
import java.util.regex.*;

/** The same offline checker reached through Android's share sheet. */
public final class LinkCheckActivity extends Activity {
 ExecutorService worker=Executors.newSingleThreadExecutor();
 @Override public void onCreate(Bundle b){super.onCreate(b);
  LinearLayout root=GuardUi.column(this);root.setBackgroundColor(GuardUi.BG);
  root.setOnApplyWindowInsetsListener((v,in)->{
      if(android.os.Build.VERSION.SDK_INT>=30){
          android.graphics.Insets bars=in.getInsets(android.view.WindowInsets.Type.systemBars());
          v.setPadding(bars.left,bars.top,bars.right,bars.bottom);
      }else v.setPadding(in.getSystemWindowInsetLeft(),in.getSystemWindowInsetTop(),in.getSystemWindowInsetRight(),in.getSystemWindowInsetBottom());
      return in;
  });
  ScrollView sc=new ScrollView(this);sc.setFillViewport(true);root.addView(sc,new LinearLayout.LayoutParams(-1,0,1));
  LinearLayout layout=new GuardUi.BoundedColumn(this,680);layout.setOrientation(1);int pad=GuardUi.dp(this,20);layout.setPadding(pad,pad,pad,pad);sc.addView(layout,new FrameLayout.LayoutParams(-1,-2,Gravity.TOP|Gravity.CENTER_HORIZONTAL));
  LinearLayout brandRow=new LinearLayout(this);brandRow.setGravity(Gravity.CENTER_VERTICAL);layout.addView(brandRow);
  ImageView brand=new ImageView(this);brand.setImageResource(R.drawable.brand_guard);brand.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
  LinearLayout.LayoutParams icon=new LinearLayout.LayoutParams(GuardUi.dp(this,42),GuardUi.dp(this,42));icon.rightMargin=GuardUi.dp(this,10);brandRow.addView(brand,icon);
  TextView word=GuardUi.label(this,"ThreatIntercept Guard",18,GuardUi.WHITE,true);brandRow.addView(word,new LinearLayout.LayoutParams(0,-2,1));
  TextView title=GuardUi.label(this,"Link check",28,GuardUi.WHITE,true);title.setPadding(0,GuardUi.dp(this,20),0,GuardUi.dp(this,4));layout.addView(title);
  layout.addView(GuardUi.label(this,"Local warning-list inspection",14,GuardUi.MUTED,false));
  LinearLayout card=GuardUi.card(this,layout,"Result");
  TextView result=GuardUi.label(this,"Checking locally…",17,GuardUi.WHITE,true);result.setTextIsSelectable(true);card.addView(result,new LinearLayout.LayoutParams(-1,-2));
  TextView privacy=GuardUi.label(this,"Guard does not visit the link or upload it. A warning-list check cannot guarantee safety.",13,GuardUi.MUTED,false);layout.addView(privacy);
  Button close=GuardUi.button(this,"Done",true,()->finish());LinearLayout.LayoutParams done=new LinearLayout.LayoutParams(-1,-2);done.setMargins(pad,GuardUi.dp(this,5),pad,pad);root.addView(close,done);
  setContentView(root);
  Intent i=getIntent();CharSequence shared=i.getCharSequenceExtra(Intent.EXTRA_TEXT);
  if(!Intent.ACTION_SEND.equals(i.getAction())||shared==null||shared.length()>16384){result.setText("Share a single HTTP(S) link or hostname.");return;}
  String raw=shared.toString().trim();Matcher m=Pattern.compile("(?i)https?://[^\\s<>]+").matcher(raw);
  String value=raw;if(m.find()){value=m.group();if(m.find()){result.setText("Multiple links received. Share one link at a time.");return;}}
  final String check=value;
  worker.execute(()->{String verdict;try{verdict=WebFeed.load(this).inspect(check);}catch(Exception e){verdict="The shared text is not a valid HTTP(S) link or hostname.";}String v=verdict;runOnUiThread(()->{if(!isFinishing()&&!isDestroyed())result.setText(v+"\n\nThe link was not opened or uploaded.");});});
 }
 @Override protected void onDestroy(){worker.shutdownNow();super.onDestroy();}
}
