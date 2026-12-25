package org.threatintercept.guard;

import android.content.Context;
import android.graphics.*;
import android.view.View;

/** Native status emblem, intentionally not a score, progress meter, or security guarantee. */
final class ShieldMark extends View {
    private final Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);
    private int tone=GuardUi.AMBER;private boolean active;
    ShieldMark(Context c){super(c);setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);}
    void state(int color,boolean enabled){if(tone!=color||active!=enabled){tone=color;active=enabled;invalidate();}}
    @Override protected void onDraw(Canvas c){
        super.onDraw(c);float scale=Math.min(getWidth(),getHeight())/100f;c.save();c.translate((getWidth()-100*scale)/2,(getHeight()-100*scale)/2);c.scale(scale,scale);
        p.setShader(new RadialGradient(50,50,48,new int[]{(tone&0xffffff)|0x33000000,(tone&0xffffff)|0x00000000},null,Shader.TileMode.CLAMP));p.setStyle(Paint.Style.FILL);c.drawCircle(50,50,48,p);p.setShader(null);
        Path shield=new Path();shield.moveTo(50,12);shield.cubicTo(59,19,70,23,82,24);shield.lineTo(82,49);shield.cubicTo(82,66,71,81,50,91);shield.cubicTo(29,81,18,66,18,49);shield.lineTo(18,24);shield.cubicTo(30,23,41,19,50,12);shield.close();
        p.setStyle(Paint.Style.FILL);p.setColor(0xff211f25);c.drawPath(shield,p);p.setStyle(Paint.Style.STROKE);p.setColor(tone);p.setStrokeWidth(2.4f);p.setStrokeJoin(Paint.Join.ROUND);p.setStrokeCap(Paint.Cap.ROUND);c.drawPath(shield,p);
        p.setStrokeWidth(4.5f);
        if(active){Path check=new Path();check.moveTo(35,51);check.lineTo(46,62);check.lineTo(66,40);c.drawPath(check,p);}
        else {c.drawLine(50,36,50,55,p);p.setStyle(Paint.Style.FILL);c.drawCircle(50,66,2.7f,p);}
        c.restore();
    }
}
