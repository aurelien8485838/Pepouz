package fr.bloquepub.app;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.ColorFilter;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PixelFormat;
import android.graphics.PorterDuff;
import android.graphics.PorterDuffXfermode;
import android.graphics.drawable.Drawable;

/** The three marks of the bottom bar, drawn like the face: outline at rest, solid for the open page. 30-unit space. */
final class NavIcon extends Drawable {
    private final int kind,size;
    private final boolean solid;
    private final Paint line=FaceView.stroke(),fill=new Paint(Paint.ANTI_ALIAS_FLAG),cut=FaceView.stroke();
    private final Path face=new Path();
    /** @param kind 0 Home, 1 Activity, 2 Settings. */
    NavIcon(Context context,int kind,boolean solid,int ink){
        this.kind=kind;this.solid=solid;size=BrandUi.dp(context,29);
        line.setColor(ink);line.setStrokeWidth(2.6f);fill.setColor(ink);
        cut.setStrokeWidth(2.6f);cut.setXfermode(new PorterDuffXfermode(PorterDuff.Mode.CLEAR));
        face.moveTo(8.8f,13.5f);face.rQuadTo(2.2f,-3.6f,4.4f,0);face.moveTo(16.8f,13.5f);face.rQuadTo(2.2f,-3.6f,4.4f,0);face.moveTo(11,18.6f);face.rQuadTo(4,3.8f,8,0);
    }
    @Override public int getIntrinsicWidth(){return size;}
    @Override public int getIntrinsicHeight(){return size;}
    @Override public void draw(Canvas canvas){
        int saved=canvas.save();canvas.translate(getBounds().left,getBounds().top);canvas.scale(getBounds().width()/30f,getBounds().height()/30f);
        switch(kind){
            case 0:
                if(solid){
                    // The features are cut out: the page shows through, whatever its colour.
                    int layer=canvas.saveLayer(0,0,30,30,null);canvas.drawCircle(15,15,13.3f,fill);canvas.drawPath(face,cut);canvas.restoreToCount(layer);
                }else{canvas.drawCircle(15,15,12,line);canvas.drawPath(face,line);}
                break;
            case 1:
                float[] tall={16,3.3f,10};
                for(int i=0;i<3;i++){
                    float x=3.3f+8.7f*i;
                    if(solid)canvas.drawRoundRect(x-1.3f,tall[i]-1.3f,x+7.3f-0.3f,28,4,4,fill);
                    else canvas.drawRoundRect(x,tall[i],x+6,26.7f,3,3,line);
                }
                break;
            default:
                if(solid){canvas.drawLine(3,9.5f,27,9.5f,line);canvas.drawLine(3,20.5f,27,20.5f,line);canvas.drawCircle(19.5f,9.5f,5.7f,fill);canvas.drawCircle(10.5f,20.5f,5.7f,fill);}
                else{
                    canvas.drawLine(3,9.5f,15.3f,9.5f,line);canvas.drawLine(23.7f,9.5f,27,9.5f,line);canvas.drawLine(3,20.5f,6.3f,20.5f,line);canvas.drawLine(14.7f,20.5f,27,20.5f,line);
                    canvas.drawCircle(19.5f,9.5f,4.2f,line);canvas.drawCircle(10.5f,20.5f,4.2f,line);
                }
        }
        canvas.restoreToCount(saved);
    }
    @Override public void setAlpha(int alpha){/* the button carries its own opacity */}
    @Override public void setColorFilter(ColorFilter filter){}
    @Override public int getOpacity(){return PixelFormat.TRANSLUCENT;}
}
