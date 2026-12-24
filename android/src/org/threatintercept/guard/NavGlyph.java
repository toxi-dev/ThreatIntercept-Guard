package org.threatintercept.guard;
import android.graphics.*;import android.graphics.drawable.Drawable;
final class NavGlyph extends Drawable {
 final int id,color,size;final Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);
 NavGlyph(int id,int color,int size){this.id=id;this.color=color;this.size=size;}
 @Override public int getIntrinsicWidth(){return size;} @Override public int getIntrinsicHeight(){return size;}
 @Override public void draw(Canvas canvas){canvas.save();canvas.translate(getBounds().left,getBounds().top);canvas.scale(getBounds().width()/24f,getBounds().height()/24f);p.setColor(color);p.setStrokeWidth(1.7f);p.setStyle(Paint.Style.STROKE);p.setStrokeCap(Paint.Cap.ROUND);p.setStrokeJoin(Paint.Join.ROUND);Path x=new Path();
  switch(id){case 0:x.moveTo(3,10);x.lineTo(12,3);x.lineTo(21,10);x.lineTo(21,21);x.lineTo(15,21);x.lineTo(15,14);x.lineTo(9,14);x.lineTo(9,21);x.lineTo(3,21);x.close();canvas.drawPath(x,p);break;case 1:canvas.drawRoundRect(3,3,21,21,4,4,p);canvas.drawLine(4,12,20,12,p);canvas.drawLine(8,7,16,7,p);canvas.drawLine(8,17,16,17,p);break;case 2:x.moveTo(12,3);x.lineTo(20,6);x.lineTo(20,13);x.quadTo(20,18,12,22);x.quadTo(4,18,4,13);x.lineTo(4,6);x.close();canvas.drawPath(x,p);canvas.drawCircle(12,12,2,p);break;case 3:canvas.drawCircle(12,12,8.5f,p);canvas.drawLine(12,7,12,12,p);canvas.drawLine(12,12,16,14,p);break;default:canvas.drawCircle(12,12,3,p);canvas.drawCircle(12,12,8,p);for(int i=0;i<8;i++){double a=i*Math.PI/4;canvas.drawLine(12+(float)Math.cos(a)*8,12+(float)Math.sin(a)*8,12+(float)Math.cos(a)*10,12+(float)Math.sin(a)*10,p);}break;}canvas.restore();}
 public void setAlpha(int a){p.setAlpha(a);}public void setColorFilter(ColorFilter f){p.setColorFilter(f);}@SuppressWarnings("deprecation") public int getOpacity(){return PixelFormat.TRANSLUCENT;}
}
