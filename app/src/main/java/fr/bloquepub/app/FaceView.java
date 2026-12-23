package fr.bloquepub.app;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.view.View;
import android.view.animation.DecelerateInterpolator;
import android.view.animation.LinearInterpolator;

/** The official mascot's eyes, mouth and ring, drawn large. Decorative: the text carries the state. */
final class FaceView extends View {
    // Left eye, right eye, mouth: quadratic curves in the mascot's own 128-unit space.
    private static final float[][] CURVES={
        {38,54,45,45,52,54, 76,54,83,45,90,54, 49,69,64,83,79,69}, // ACTIVE
        {45,52,45,55,45,58, 83,52,83,55,83,58, 54,76,64,76.5f,74,76}, // LIMITED
        {39,56,45,51,51,49, 77,49,83,51,89,56, 53,78,64,71,75,78}, // ERROR: sorry, never angry
        {38,51,45,60,52,51, 76,51,83,60,90,51, 55,73,64,73,73,73}, // PAUSED
        {38,54,45,45,52,54, 83,50,83,54,83,58, 53,73,64,80,75,73}, // STARTING
        {45,48,45,53,45,58, 83,52,83,55,83,58, 57,76,64,72,71,76}, // CHECK
    };
    private static final float[] CLOSED={38,53,45,53.5f,52,53, 76,53,83,53.5f,90,53};
    static final long BLINK_MS=240L;
    private static final float LEFT=25f,WIDTH=78f;
    private final boolean peek;
    private final Paint ink=stroke(),ring=stroke();
    private final Path path=new Path();
    private float[] shown=CURVES[VisageLook.PAUSED.ordinal()];
    private VisageLook look;
    private ValueAnimator morph;
    FaceView(Context context,boolean peek){
        super(context);this.peek=peek;
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
    }
    private static Paint stroke(){
        Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);p.setStyle(Paint.Style.STROKE);p.setStrokeCap(Paint.Cap.ROUND);return p;
    }
    void show(VisageLook next,boolean animate){
        if(next==look)return;
        stop();look=next;
        final int inkFrom=ink.getColor(),ringFrom=ring.getColor(),inkTo=getContext().getColor(next.ink),ringTo=getContext().getColor(next.ring);
        ink.setColor(inkTo);ring.setColor(ringTo);
        if(peek)setBackgroundColor(getContext().getColor(next.bg));
        final float[] from=shown,to=CURVES[next.ordinal()];
        if(!animate||!UiMotion.allowed(this)){shown=to;invalidate();return;}
        // Finite: one short change of expression per real state change.
        // Waking up and falling asleep are the two moments worth showing: eyes first, then the mouth.
        final boolean felt=!peek&&(next==VisageLook.ACTIVE||next==VisageLook.PAUSED),smile=next==VisageLook.ACTIVE;
        morph=ValueAnimator.ofFloat(0f,1f);morph.setDuration(felt?UiMotion.FELT_MS:UiMotion.STATUS_MS);
        final android.animation.ArgbEvaluator mix=new android.animation.ArgbEvaluator();final float pace=felt?UiMotion.FELT_MS/(float)UiMotion.GROUND_MS:1f;
        if(!peek){ink.setColor(inkFrom);ring.setColor(ringFrom);}
        morph.setInterpolator(felt?new LinearInterpolator():new DecelerateInterpolator());
        morph.addUpdateListener(a->{
            float t=(Float)a.getAnimatedValue(),eyes=felt?eased(t/0.6f):t,mouth=felt?eased((t-0.3f)/0.7f):t;
            // The smile goes slightly too far, then settles exactly on the approved curve.
            if(felt&&smile)mouth+=0.35f*(float)Math.sin(Math.PI*mouth)*mouth;
            float[] step=new float[to.length];
            for(int i=0;i<step.length;i++)step[i]=from[i]+(to[i]-from[i])*(i<12?eyes:mouth);
            if(!peek){float k=Math.min(1f,t*pace);ink.setColor((Integer)mix.evaluate(k,inkFrom,inkTo));ring.setColor((Integer)mix.evaluate(k,ringFrom,ringTo));}
            shown=step;invalidate();
        });
        morph.start();
    }
    /** One short blink of the smiling face. Finite, and silent when the system asks for no motion. */
    void blink(){
        if(peek||look!=VisageLook.ACTIVE||morph!=null&&morph.isRunning()||!UiMotion.allowed(this))return;
        final float[] open=CURVES[VisageLook.ACTIVE.ordinal()];
        morph=ValueAnimator.ofFloat(0f,1f,0f);morph.setDuration(BLINK_MS);
        morph.addUpdateListener(a->{
            float k=(Float)a.getAnimatedValue();float[] step=open.clone();
            for(int i=0;i<12;i++)step[i]=open[i]+(CLOSED[i]-open[i])*k;
            shown=step;invalidate();
        });
        morph.start();
    }
    private static float eased(float t){
        float k=Math.max(0f,Math.min(1f,t));return k*k*(3f-2f*k);
    }
    void stop(){
        if(morph==null)return;
        morph.cancel();morph=null;
        if(look!=null){shown=CURVES[look.ordinal()];ink.setColor(getContext().getColor(look.ink));ring.setColor(getContext().getColor(look.ring));invalidate();}
    }
    @Override protected void onDetachedFromWindow(){stop();super.onDetachedFromWindow();}
    private float units(){return peek?26f:74f;}
    @Override protected void onMeasure(int widthSpec,int heightSpec){
        int width=MeasureSpec.getSize(widthSpec);
        int limit=Math.round(getResources().getDisplayMetrics().heightPixels*(peek?0.15f:BrandUi.shortScreen(getContext())?0.27f:0.42f));
        setMeasuredDimension(width,Math.min(Math.round(width*units()/WIDTH),limit));
    }
    @Override protected void onDraw(Canvas canvas){
        float unit=getHeight()/units(),x=(getWidth()-WIDTH*unit)/2f-LEFT*unit,y=-(peek?40f:34f)*unit;
        if(!peek){
            // The ring always crosses the whole width, whatever the screen ratio.
            float w=getWidth()/WIDTH;
            path.rewind();path.moveTo(-LEFT*w,y+86*unit);
            path.cubicTo((14-LEFT)*w,y+112*unit,(82-LEFT)*w,y+98*unit,(111-LEFT)*w,y+66*unit);
            ring.setStrokeWidth(8*unit);canvas.drawPath(path,ring);
        }
        ink.setStrokeWidth(5.6f*unit);
        for(int i=0;i<(peek?12:18);i+=6){
            path.rewind();path.moveTo(x+shown[i]*unit,y+shown[i+1]*unit);
            path.quadTo(x+shown[i+2]*unit,y+shown[i+3]*unit,x+shown[i+4]*unit,y+shown[i+5]*unit);
            canvas.drawPath(path,ink);
        }
    }
}
