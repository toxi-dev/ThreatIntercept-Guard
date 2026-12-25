package org.threatintercept.guard;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Build;
import android.os.SystemClock;
import android.graphics.Color;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import android.widget.*;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** Dedicated, private entry point. No password is stored in Activity state or sent to another app. */
public final class PrivacyCheckActivity extends Activity {
    private static long lastAttempt=-100_000L;
    private static synchronized boolean claimLookup(){
        long now=SystemClock.elapsedRealtime();
        if(now-lastAttempt<10_000L)return false;
        lastAttempt=now;return true;
    }
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private AtomicBoolean current;
    private EditText password;
    private TextView result;
    private Button lookup;
    private boolean destroyed=false;
    @Override public void onCreate(Bundle b){
        super.onCreate(b);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE|WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN);
        LinearLayout root=GuardUi.column(this);root.setBackgroundColor(GuardUi.BG);
        root.setOnApplyWindowInsetsListener((v,in)->{
            if(Build.VERSION.SDK_INT>=30){
                android.graphics.Insets bars=in.getInsets(android.view.WindowInsets.Type.systemBars()|android.view.WindowInsets.Type.ime());
                v.setPadding(bars.left,bars.top,bars.right,bars.bottom);
            }else v.setPadding(in.getSystemWindowInsetLeft(),in.getSystemWindowInsetTop(),in.getSystemWindowInsetRight(),in.getSystemWindowInsetBottom());
            return in;
        });
        LinearLayout header=new LinearLayout(this);header.setGravity(Gravity.CENTER_VERTICAL);header.setPadding(dp(16),dp(10),dp(16),dp(10));root.addView(header);
        Button back=GuardUi.button(this,"‹ Back",false,this::finish);header.addView(back,new LinearLayout.LayoutParams(-2,-2));
        TextView heading=GuardUi.label(this,"Privacy check",22,GuardUi.WHITE,true);heading.setPadding(dp(14),0,0,0);header.addView(heading,new LinearLayout.LayoutParams(0,-2,1));
        GuardUi.separator(this,root);
        ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        LinearLayout page=new GuardUi.BoundedColumn(this,680);page.setOrientation(1);page.setPadding(dp(20),dp(20),dp(20),dp(28));scroll.addView(page,new FrameLayout.LayoutParams(-1,-2,Gravity.TOP|Gravity.CENTER_HORIZONTAL));
        page.setFocusableInTouchMode(true);page.requestFocus();
        TextView marker=GuardUi.label(this,"ACCOUNT SECURITY",11,GuardUi.MUTED,true);marker.setLetterSpacing(.15f);page.addView(marker);
        page.addView(GuardUi.label(this,"Check exposure",30,GuardUi.WHITE,true));
        page.addView(GuardUi.label(this,"Use independent Have I Been Pwned checks. Guard cannot tell whether an account is currently compromised.",14,GuardUi.MUTED,false));

        LinearLayout pass=GuardUi.card(this,page,"Password exposure");
        pass.addView(GuardUi.label(this,"Check whether a password appears in known breach records. Enter a password you choose to check, not a username or your vault contents.",14,GuardUi.MUTED,false));
        password=new EditText(this);
        password.setSingleLine(true);password.setTextSize(16);password.setTextColor(GuardUi.WHITE);password.setHintTextColor(GuardUi.MUTED);password.setHint("Password to check");
        password.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD|InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        password.setTransformationMethod(android.text.method.PasswordTransformationMethod.getInstance());
        password.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        password.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING|android.view.inputmethod.EditorInfo.IME_ACTION_NONE);
        password.setSaveEnabled(false);password.setFreezesText(false);password.setFilters(new InputFilter[]{new InputFilter.LengthFilter(PwnedPasswords.MAX_PASSWORD_CHARS)});
        password.setBackground(GuardUi.surface(this,GuardUi.INSET,13,GuardUi.BORDER));password.setPadding(dp(14),dp(12),dp(14),dp(12));password.setMinimumHeight(dp(52));pass.addView(password,new LinearLayout.LayoutParams(-1,-2));
        pass.addView(GuardUi.label(this,"On tap, Guard hashes locally and sends only the first 5 SHA-1 hex characters over HTTPS. The full hash and password are never sent. The service can observe your IP and that short prefix.",12,GuardUi.MUTED,false));
        lookup=GuardUi.button(this,"Check password",true,this::startLookup);pass.addView(lookup,new LinearLayout.LayoutParams(-1,-2));
        Button clear=GuardUi.button(this,"Clear input / cancel",false,this::clearAndCancel);LinearLayout.LayoutParams cp=new LinearLayout.LayoutParams(-1,-2);cp.topMargin=dp(7);pass.addView(clear,cp);
        result=GuardUi.label(this,"Ready for an explicitly requested check.",14,GuardUi.MUTED,true);result.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);result.setPadding(0,dp(14),0,0);pass.addView(result);

        LinearLayout email=GuardUi.card(this,page,"Email & account breaches");
        email.addView(GuardUi.label(this,"Search your own email address on the official Have I Been Pwned website. Guard does not collect or transmit your email. The authenticated breach API needs a subscription, so this is a browser handoff.",14,GuardUi.MUTED,false));
        Button web=GuardUi.button(this,"Open official breach search",false,()->{
            clearAndCancel();
            try{startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse("https://haveibeenpwned.com/")));}catch(Exception e){Toast.makeText(this,"No browser available",Toast.LENGTH_SHORT).show();}
        });email.addView(web,new LinearLayout.LayoutParams(-1,-2));
        page.addView(GuardUi.label(this,"A password not listed in a breach is not necessarily strong or safe. Use unique passwords, a password manager and multifactor authentication.",12,GuardUi.MUTED,false));
        setContentView(root);
    }

    private int dp(float d){return GuardUi.dp(this,d);}
    private void startLookup(){
        if(current!=null)return;
        Editable input=password.getText();
        if(input.length()==0){
            result.setText("Enter a password first.");result.setTextColor(GuardUi.AMBER);return;
        }
        if(!claimLookup()){
            input.clear();result.setText("Wait at least 10 seconds between checks.");result.setTextColor(GuardUi.AMBER);return;
        }
        char[] local=new char[input.length()];input.getChars(0,input.length(),local,0);input.clear();
        InputMethodManager ime=(InputMethodManager)getSystemService(INPUT_METHOD_SERVICE);
        if(ime!=null)ime.hideSoftInputFromWindow(password.getWindowToken(),0);
        final AtomicBoolean token=new AtomicBoolean();current=token;lookup.setEnabled(false);password.setEnabled(false);
        result.setText("Checking the padded range…");result.setTextColor(GuardUi.MUTED);
        try{
            worker.execute(()->{
                long count=-1L;
                try{count=PwnedPasswords.check(local,token);}catch(Exception ignored){/* do not retain, log or echo request data */}
                finally{Arrays.fill(local,'\0');}
                final long found=count;
                runOnUiThread(()->{
                    if(destroyed||current!=token)return;
                    current=null;lookup.setEnabled(true);password.setEnabled(true);password.getText().clear();
                    if(token.get()){result.setText("Check cancelled. No breach verdict.");result.setTextColor(GuardUi.MUTED);return;}
                    if(found<0){
                        result.setText("Check unavailable. No breach verdict; try again later.");result.setTextColor(GuardUi.AMBER);
                    }else if(found>0){
                        result.setText("Password exposed • "+String.format(Locale.US,"%,d",found)+" appearances in the Pwned Passwords dataset. Change it anywhere it is used.");result.setTextColor(GuardUi.AMBER);
                    }else{
                        result.setText("No matching password in the returned range. This is not a guarantee of safety.");result.setTextColor(GuardUi.WHITE);
                    }
                });
            });
        }catch(RejectedExecutionException e){Arrays.fill(local,'\0');current=null;clearAndCancel();}
    }
    private void clearAndCancel(){
        if(current!=null)current.set(true);
        if(password!=null){password.getText().clear();password.setEnabled(current==null);}
        if(lookup!=null)lookup.setEnabled(current==null);
        if(result!=null){result.setText(current==null?"Ready for an explicitly requested check.":"Cancelling check…");result.setTextColor(GuardUi.MUTED);}
    }
    @Override protected void onPause(){clearAndCancel();super.onPause();}
    @Override protected void onDestroy(){destroyed=true;clearAndCancel();worker.shutdown();super.onDestroy();}
}
