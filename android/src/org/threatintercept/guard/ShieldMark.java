package org.threatintercept.guard;
import android.content.Context;
import android.graphics.*;
import android.view.View;
/** Crisp native protection emblem, scaled with density; status never assumes full protection. */
final class ShieldMark extends View {
 private final Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);
 private int tone=0xffffc27a;private boolean active;
 ShieldMark(Context c){super(c);setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);}
 void state(int color,boolean enabled){if(tone!=color||active!=enabled){tone=color;active=enabled;invalidate();}}
 @Override protected void onDraw(Canvas c){super.onDraw(c);float scale=Math.min(getWidth(),getHeight())/120f;c.save();c.translate((getWidth()-120*scale)/2,(getHeight()-120*scale)/2);c.scale(scale,scale);
  p.setStyle(Paint.Style.FILL);p.setColor(0xff141e28);c.drawCircle(60,60,55,p);p.setStyle(Paint.Style.STROKE);p.setStrokeWidth(1);p.setColor(0xff2b3a49);c.drawCircle(60,60,54,p);c.drawCircle(60,60,45,p);p.setColor(tone);p.setStrokeWidth(3.2f);p.setStrokeCap(Paint.Cap.ROUND);c.drawArc(6,6,114,114,-90,active?295:92,false,p);
  Path shield=new Path();shield.moveTo(60,28);shield.lineTo(86,39);shield.lineTo(86,59);shield.cubicTo(86,73,74,85,60,92);shield.cubicTo(46,85,34,73,34,59);shield.lineTo(34,39);shield.close();
  p.setStyle(Paint.Style.FILL);p.setColor(0xff202d3b);c.drawPath(shield,p);p.setStyle(Paint.Style.STROKE);p.setColor(tone);p.setStrokeWidth(2.5f);p.setStrokeJoin(Paint.Join.ROUND);c.drawPath(shield,p);
  p.setStrokeWidth(4);if(active){Path check=new Path();check.moveTo(48,58);check.lineTo(57,67);check.lineTo(73,49);c.drawPath(check,p);}else{c.drawLine(60,45,60,61,p);p.setStyle(Paint.Style.FILL);c.drawCircle(60,71,2.4f,p);}c.restore();
 }
}
