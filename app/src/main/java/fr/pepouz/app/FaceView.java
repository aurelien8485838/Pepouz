package fr.pepouz.app;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PathMeasure;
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
    static final long BLINK_MS=240L,TWICE_MS=520L,WINK_MS=480L,GRIN_MS=900L,ASIDE_MS=1300L,DOZE_MS=3600L;
    // Three small "z" above the right eye, asleep during a pause: centre, half size, stroke.
    private static final float[][] ZED={{86,45,1.6f,1.1f},{91,40.5f,2.1f,1.35f},{97,35,2.7f,1.6f}};
    static final float STROKE=5.6f;
    private static final float LEFT=25f,WIDTH=78f;
    private final boolean peek;
    private final Paint ink=stroke(),ring=stroke(),tail=stroke(),zed=stroke();
    private final Path path=new Path(),band=new Path(),part=new Path();
    private final PathMeasure measure=new PathMeasure();
    private float bandFrom,bandTo;
    private float[] shown=CURVES[VisageLook.PAUSED.ordinal()];
    private VisageLook look;
    private ValueAnimator morph;
    // Share of the ring that is filled: complete, except while a pause runs out.
    private float filled=1f,share=1f;
    private boolean away,changing;
    // Sleep: how visible the "z" are, how far their rise has gone, and one slow breath.
    private float asleep,rise,breath;
    private int turn;
    FaceView(Context context,boolean peek){
        super(context);this.peek=peek;zed.setStrokeJoin(Paint.Join.ROUND);
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
    }
    static Paint stroke(){
        Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);p.setStyle(Paint.Style.STROKE);p.setStrokeCap(Paint.Cap.ROUND);return p;
    }
    private int color(int resource){return getContext().getColor(resource);}
    private int tailOf(VisageLook l){return color(l==VisageLook.PAUSED?R.color.visage_paused_left:l.ring);}
    /** Under a complete ring this colour is never seen; while it fills, it is the ground itself. */
    private int bandOf(VisageLook l){return color(l==VisageLook.PAUSED?l.ring:l.bg);}
    void show(VisageLook next,boolean animate){show(next,animate,next==VisageLook.PAUSED?0f:1f);}
    /** The share is a measurement (time left in a pause): it is shown even when motion is off. */
    void show(VisageLook next,boolean animate,float left){
        if(next==look){
            if(share==left)return;
            share=left;if(!changing||morph==null||!morph.isRunning()){filled=left;asleep=sleeps()?1f:0f;invalidate();}
            return;
        }
        stop();look=next;share=left;
        final int inkFrom=ink.getColor(),ringFrom=ring.getColor(),tailFrom=tail.getColor(),inkTo=color(next.ink),ringTo=bandOf(next),tailTo=tailOf(next);
        settle();
        if(peek)setBackgroundColor(color(next.bg));
        final float[] from=shown,to=CURVES[next.ordinal()];final float full=filled;
        if(!animate||!UiMotion.allowed(this)){shown=to;filled=share;asleep=sleeps()?1f:0f;invalidate();return;}
        // Finite: one short change of expression per real state change.
        // Waking up and falling asleep are the two moments worth showing: eyes first, then the mouth.
        final boolean felt=!peek&&(next==VisageLook.ACTIVE||next==VisageLook.PAUSED),smile=next==VisageLook.ACTIVE;
        changing=true;morph=ValueAnimator.ofFloat(0f,1f);morph.setDuration(felt?UiMotion.FELT_MS:UiMotion.STATUS_MS);
        final android.animation.ArgbEvaluator mix=new android.animation.ArgbEvaluator();final float pace=felt?UiMotion.FELT_MS/(float)UiMotion.GROUND_MS:1f;
        if(!peek){ink.setColor(inkFrom);ring.setColor(ringFrom);tail.setColor(tailFrom);}
        morph.setInterpolator(felt?new LinearInterpolator():new DecelerateInterpolator());
        morph.addUpdateListener(a->{
            float t=(Float)a.getAnimatedValue(),eyes=felt?UiMotion.eased(t/0.6f):t,mouth=felt?UiMotion.eased((t-0.3f)/0.7f):t;
            // The smile goes slightly too far, then settles exactly on the approved curve.
            if(felt&&smile)mouth+=0.35f*(float)Math.sin(Math.PI*mouth)*mouth;
            float[] step=new float[to.length];
            for(int i=0;i<step.length;i++)step[i]=from[i]+(to[i]-from[i])*(i<12?eyes:mouth);
            if(!peek){
                float k=Math.min(1f,t*pace);
                ink.setColor((Integer)mix.evaluate(k,inkFrom,inkTo));ring.setColor((Integer)mix.evaluate(k,ringFrom,ringTo));tail.setColor((Integer)mix.evaluate(k,tailFrom,tailTo));
                filled=full+(share-full)*UiMotion.eased(t);
                if(sleeps())asleep=UiMotion.eased((t-0.5f)*2f);
            }
            shown=step;invalidate();
        });
        morph.start();
    }
    /** Asleep only during a pause that ends by itself; a protection that is off keeps a plain closed face. */
    private boolean sleeps(){return !peek&&look==VisageLook.PAUSED&&share>0f;}
    private interface Move {void at(float t,float[] step,float[] open);}
    /** One short movement of the settled face. Finite, and silent when the system asks for no motion. */
    private void play(long duration,Move move){
        if(peek||away||look==null||morph!=null&&morph.isRunning()||!UiMotion.allowed(this))return;
        final float[] open=CURVES[look.ordinal()];
        changing=false;morph=ValueAnimator.ofFloat(0f,1f);morph.setDuration(duration);morph.setInterpolator(new LinearInterpolator());
        morph.addUpdateListener(a->{float[] step=open.clone();move.at((Float)a.getAnimatedValue(),step,open);shown=step;invalidate();});
        morph.start();
    }
    private static float bump(float t){return (float)Math.sin(Math.PI*t);}
    /** Goes there, stays a moment, comes back. */
    private static float hold(float t,float in,float out){return UiMotion.eased(t/in)*(1f-UiMotion.eased((t-out)/(1f-out)));}
    private static void shut(float[] step,float[] open,int from,int to,float k){for(int i=from;i<to;i++)step[i]=open[i]+(CLOSED[i]-open[i])*k;}
    private static void widen(float[] step,float[] open,float k){
        final float[] rest=CURVES[VisageLook.PAUSED.ordinal()];
        for(int i=12;i<18;i++)step[i]=open[i]+(open[i]-rest[i])*k;
    }
    private void blink(){play(BLINK_MS,(t,step,open)->shut(step,open,0,12,bump(t)));}
    private void twice(){play(TWICE_MS,(t,step,open)->shut(step,open,0,12,Math.abs((float)Math.sin(2*Math.PI*t))));}
    private void wink(){play(WINK_MS,(t,step,open)->{float k=hold(t,0.25f,0.6f);shut(step,open,6,12,k);widen(step,open,0.15f*k);});}
    private void grin(){play(GRIN_MS,(t,step,open)->widen(step,open,0.3f*hold(t,0.25f,0.6f)));}
    /** The eyes drift to one side, on their own. */
    private void aside(){play(ASIDE_MS,(t,step,open)->{float k=-5f*hold(t,0.2f,0.75f);for(int i=0;i<12;i+=2)step[i]=open[i]+k;});}
    /** One slow breath while the three "z" rise one after the other. */
    private void doze(){play(DOZE_MS,(t,step,open)->{breath=bump(t);rise=t<1f?t:0f;});}
    /** The end of the opening: the smile widens a little, once. */
    void cheer(){if(look==VisageLook.ACTIVE)play(BLINK_MS,(t,step,open)->widen(step,open,0.16f*bump(t)));}
    /** Life at rest, chosen by the caller's chance from 0 to 1: mostly a blink, sometimes two, rarely a look aside.
     * Nothing playful while something is wrong. */
    void live(float chance){
        if(sleeps())doze();
        else if(look==VisageLook.ACTIVE){if(chance<0.2f)twice();else if(chance<0.28f)aside();else blink();}
    }
    /** Answer to a touch on the face: a blink, a wink, then a wide smile. */
    void touched(){
        if(sleeps()){doze();return;}
        if(look!=VisageLook.ACTIVE)return;
        switch(turn++%3){case 0:blink();break;case 1:wink();break;default:grin();}
    }
    private void settle(){ink.setColor(color(look.ink));ring.setColor(bandOf(look));tail.setColor(tailOf(look));}
    void stop(){
        if(morph==null)return;
        morph.cancel();morph=null;
        rise=breath=0f;
        if(look!=null){shown=CURVES[look.ordinal()];filled=share;asleep=sleeps()?1f:0f;settle();invalidate();}
    }
    @Override protected void onDetachedFromWindow(){stop();super.onDetachedFromWindow();}

    // ---- Read by FaceTravel, which draws the features while they move between two places
    void away(boolean value){if(away!=value){away=value;invalidate();}}
    boolean peek(){return peek;}
    float unit(){return getHeight()/units();}
    float originX(){return (getWidth()-WIDTH*unit())/2f-LEFT*unit();}
    float originY(){return -(peek?40f:34f)*unit();}
    int inkColor(){return ink.getColor();}
    float[] pose(){return shown;}
    static void feature(Canvas canvas,Paint paint,Path path,float[] c,int i,float x,float y,float unit){
        path.rewind();path.moveTo(x+c[i]*unit,y+c[i+1]*unit);
        path.quadTo(x+c[i+2]*unit,y+c[i+3]*unit,x+c[i+4]*unit,y+c[i+5]*unit);
        canvas.drawPath(path,paint);
    }

    private float units(){return peek?26f:74f;}
    @Override protected void onMeasure(int widthSpec,int heightSpec){
        int width=MeasureSpec.getSize(widthSpec);
        // On Home, the column decides the height from the room really left by the words.
        setMeasuredDimension(width,MeasureSpec.getMode(heightSpec)==MeasureSpec.EXACTLY?MeasureSpec.getSize(heightSpec):wanted(width));
    }
    /** The height the face takes when nothing else asks for the room. */
    int wanted(int width){
        return Math.min(Math.round(width*units()/WIDTH),Math.round(getResources().getDisplayMetrics().heightPixels*(peek?0.15f:0.42f)));
    }
    @Override protected void onSizeChanged(int width,int height,int oldWidth,int oldHeight){
        if(peek||width==0||height==0)return;
        // The ring always crosses the whole width, whatever the screen ratio.
        float w=width/WIDTH,unit=unit(),y=originY();
        band.rewind();band.moveTo(-LEFT*w,y+86*unit);
        band.cubicTo((14-LEFT)*w,y+112*unit,(82-LEFT)*w,y+98*unit,(111-LEFT)*w,y+66*unit);
        ring.setStrokeWidth(8*unit);tail.setStrokeWidth(8*unit);
        // Only the visible part counts: half of the pause is half of what is seen.
        measure.setPath(band,false);bandFrom=lengthAt(0f);bandTo=lengthAt(width);
    }
    private float lengthAt(float x){
        float low=0f,high=measure.getLength();float[] at=new float[2];
        for(int i=0;i<18;i++){float middle=(low+high)/2f;if(measure.getPosTan(middle,at,null)&&at[0]<x)low=middle;else high=middle;}
        return low;
    }
    @Override protected void onDraw(Canvas canvas){
        if(!peek){
            if(filled>=1f)canvas.drawPath(band,tail);
            else{
                canvas.drawPath(band,ring);
                if(filled>0f){part.rewind();if(measure.getSegment(0f,bandFrom+(bandTo-bandFrom)*filled,part,true))canvas.drawPath(part,tail);}
            }
        }
        if(away)return;
        float unit=unit(),x=originX(),y=originY()+breath*unit;
        ink.setStrokeWidth(STROKE*unit);
        for(int i=0;i<(peek?12:18);i+=6)feature(canvas,ink,path,shown,i,x,y,unit);
        if(asleep>0f&&sleeps())for(int i=0;i<ZED.length;i++)zed(canvas,ZED[i],UiMotion.clamp(rise*1.6f-i*0.25f),x,originY(),unit);
    }
    /** Rises and fades, then comes back at its place. Still and visible when nothing moves. */
    private void zed(Canvas canvas,float[] z,float k,float x,float y,float unit){
        boolean leaving=k<0.72f;float gone=UiMotion.eased(k/0.72f),h=z[2]*unit;
        float cx=x+(z[0]+(leaving?0.8f*(float)Math.sin(k*6f):0f))*unit,cy=y+(z[1]-(leaving?5f*gone:0f))*unit;
        zed.setColor(ink.getColor());zed.setStrokeWidth(z[3]*unit);
        zed.setAlpha(Math.round(191*asleep*(leaving?1f-gone:UiMotion.eased((k-0.72f)/0.28f))));
        path.rewind();path.moveTo(cx-h,cy-h);path.lineTo(cx+h,cy-h);path.lineTo(cx-h,cy+h);path.lineTo(cx+h,cy+h);canvas.drawPath(path,zed);
    }
}
