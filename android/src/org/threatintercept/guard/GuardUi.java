package org.threatintercept.guard;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.graphics.drawable.StateListDrawable;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Shared native Android visual language. No external UI library or hidden data access. */
final class GuardUi {
    static final int BG=0xff101215, NAV=0xff17191e, CARD=0xff1a1d23, INSET=0xff12151a,
        BORDER=0xff30343b, WHITE=0xfff4f5f7, MUTED=0xffb7beca, RED=0xffe33a52,
        AMBER=0xffffc27a, GREEN=0xff75dcb1;
    private GuardUi(){}
    static int dp(Context c,float d){return (int)(d*c.getResources().getDisplayMetrics().density+.5f);}
    static LinearLayout column(Context c){LinearLayout l=new LinearLayout(c);l.setOrientation(LinearLayout.VERTICAL);return l;}
    static GradientDrawable surface(Context c,int color,int radius,int border){
        GradientDrawable g=new GradientDrawable();g.setColor(color);g.setCornerRadius(dp(c,radius));if(border!=0)g.setStroke(dp(c,1),border);return g;
    }
    static GradientDrawable hero(Context c){
        GradientDrawable g=new GradientDrawable(GradientDrawable.Orientation.TL_BR,new int[]{0xff2a1c24,0xff202129,0xff191c22});
        g.setCornerRadius(dp(c,22));g.setStroke(dp(c,1),0xff50323e);return g;
    }
    static RippleDrawable ripple(Context c,int base,int border,int radius){
        return new RippleDrawable(ColorStateList.valueOf(0x24ffffff),surface(c,base,radius,border),surface(c,0xffffffff,radius,0));
    }
    static TextView label(Context c,String value,int size,int color,boolean bold){
        TextView t=new TextView(c);t.setText(value);t.setTextSize(size);t.setTextColor(color);t.setTypeface(Typeface.create(bold?"sans-serif-medium":"sans-serif",0));
        t.setPadding(0,dp(c,3),0,dp(c,5));t.setLineSpacing(dp(c,2),1f);return t;
    }
    static void replaceText(TextView view,CharSequence value){if(!TextUtils.equals(view.getText(),value))view.setText(value);}
    static Button button(Context c,String title,boolean primary,Runnable action){
        Button b=new Button(c);b.setText(title);b.setAllCaps(false);b.setTextSize(15);b.setTypeface(Typeface.create("sans-serif-medium",0));b.setTextColor(new ColorStateList(new int[][]{new int[]{-android.R.attr.state_enabled},new int[]{}},new int[]{0xff9297a1,WHITE}));
        b.setPadding(dp(c,13),dp(c,11),dp(c,13),dp(c,11));b.setMinHeight(dp(c,50));b.setMinimumHeight(dp(c,50));b.setGravity(Gravity.CENTER);b.setElevation(0f);b.setStateListAnimator(null);
        StateListDrawable backgrounds=new StateListDrawable();
        backgrounds.addState(new int[]{-android.R.attr.state_enabled},surface(c,0xff262931,13,BORDER));
        backgrounds.addState(new int[]{},ripple(c,primary?0xffc32943:0xff252931,primary?0xffdc4f64:BORDER,13));
        b.setBackground(backgrounds);b.setOnClickListener(v->action.run());return b;
    }
    static LinearLayout card(Context c,LinearLayout parent,String title){
        LinearLayout l=column(c);l.setPadding(dp(c,16),dp(c,15),dp(c,16),dp(c,16));l.setBackground(surface(c,CARD,18,BORDER));
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.bottomMargin=dp(c,12);parent.addView(l,p);
        TextView h=label(c,title,18,WHITE,true);h.setPadding(0,0,0,dp(c,8));if(android.os.Build.VERSION.SDK_INT>=28)h.setAccessibilityHeading(true);l.addView(h);return l;
    }
    static void separator(Context c,LinearLayout parent){View divider=new View(c);divider.setBackgroundColor(BORDER);parent.addView(divider,new LinearLayout.LayoutParams(-1,dp(c,1)));}
    /** On wider devices constrain content measure, not font scale or app navigation. */
    static final class BoundedColumn extends LinearLayout{
        private final int widthDp;
        BoundedColumn(Context c,int widthDp){super(c);this.widthDp=widthDp;}
        @Override protected void onMeasure(int w,int h){
            int width=MeasureSpec.getSize(w),limit=dp(getContext(),widthDp);
            super.onMeasure(MeasureSpec.getMode(w)!=MeasureSpec.UNSPECIFIED&&width>limit?MeasureSpec.makeMeasureSpec(limit,MeasureSpec.EXACTLY):w,h);
        }
    }
}
