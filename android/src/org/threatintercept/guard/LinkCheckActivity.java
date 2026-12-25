package org.threatintercept.guard;
import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.widget.*;
import android.view.ViewGroup;
import java.util.concurrent.*;
import java.util.regex.*;
public final class LinkCheckActivity extends Activity {
 ExecutorService worker=Executors.newSingleThreadExecutor();
 @Override public void onCreate(Bundle b){super.onCreate(b);
  LinearLayout layout=new LinearLayout(this);layout.setOrientation(1);layout.setPadding(32,32,32,32);layout.setBackgroundColor(0xff111923);
  TextView title=new TextView(this);title.setText("ThreatIntercept • Link check");title.setTextColor(0xfff3f6fb);title.setTextSize(24);layout.addView(title);
  TextView result=new TextView(this);result.setTextColor(0xfff3f6fb);result.setTextSize(17);result.setText("Checking locally…");layout.addView(result,new LinearLayout.LayoutParams(-1,-2)); 
  Button close=new Button(this);close.setText("Done");close.setOnClickListener(v->finish());layout.addView(close);setContentView(layout);
  Intent i=getIntent();CharSequence shared=i.getCharSequenceExtra(Intent.EXTRA_TEXT);
  if(!Intent.ACTION_SEND.equals(i.getAction())||shared==null||shared.length()>16384){result.setText("Share a single HTTP(S) link or hostname.");return;}
  String raw=shared.toString().trim();Matcher m=Pattern.compile("(?i)https?://[^\\s<>]+").matcher(raw);
  String value=raw;if(m.find()){value=m.group();if(m.find()){result.setText("Multiple links received. Share one link at a time.");return;}}
  final String check=value;
  worker.execute(()->{String verdict;try{verdict=WebFeed.load(this).inspect(check);}catch(Exception e){verdict="The shared text is not a valid HTTP(S) link or hostname.";}String v=verdict;runOnUiThread(()->{if(!isFinishing())result.setText(v+"\n\nThe link was not opened or uploaded.");});});
 }
 @Override protected void onDestroy(){worker.shutdownNow();super.onDestroy();}
}
