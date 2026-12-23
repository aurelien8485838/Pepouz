package fr.bloquepub.app;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import java.util.function.IntSupplier;

/** The one face of the application, moving once from a place to another: icon to Home, Home to a coloured band
 * and back. Drawn for less than half a second, then removed; it never receives a touch and never holds a state. */
final class FaceTravel extends View implements ViewTreeObserver.OnPreDrawListener {
    interface Step {void at(float progress);}
    // The approved launcher icon, in the same 128-unit space as the face.
    private static final float[] ICON=new float[18];
    private static final float ICON_STROKE=8f,ICON_CENTRE_Y=60f,GROWN=0.72f;
    static{
        float[] drawn={33,54,43.5f,40,54,54, 74,54,84.5f,40,95,54, 44,71,64,91,84,71};
        for(int i=0;i<ICON.length;i++)ICON[i]=drawn[i]*0.94f+(i%2==0?3.84f:-0.16f);
    }
    final boolean opening;
    private final FaceView goal;
    private final IntSupplier ground;
    private final Paint ink=FaceView.stroke(),fill=new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path path=new Path(),shield=new Path(),half=new Path();
    private final android.animation.ArgbEvaluator mix=new android.animation.ArgbEvaluator();
    private float[] from=ICON;
    private float fromX,fromY,fromUnit,fromBottom,goalX,goalY,goalUnit,goalBottom,progress;
    private int fromInk;
    private boolean fromMouth=true,ready,held;
    private ValueAnimator run;
    private Step step;
    private Runnable begun,settled;

    FaceTravel(Context context,FaceView goal,boolean opening,IntSupplier ground){
        super(context);this.goal=goal;this.opening=opening;this.ground=ground;
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
        if(opening){
            shield.moveTo(64,16);shield.cubicTo(50,25,36,29,26,31);shield.quadTo(21,32,21,38);shield.cubicTo(22,72,38,98,64,112);
            shield.cubicTo(90,98,106,72,107,38);shield.quadTo(107,32,102,31);shield.cubicTo(92,29,78,25,64,16);shield.close();
            half.moveTo(64,16);half.cubicTo(78,25,92,29,102,31);half.quadTo(107,32,107,38);half.cubicTo(106,72,90,98,64,112);half.close();
            fromInk=color(R.color.visage_active_ink);
        }
    }
    private int color(int resource){return getContext().getColor(resource);}
    private static int[] place(View v){int[] at=new int[2];v.getLocationInWindow(at);return at;}
    /** Remembers where the face is now, relative to the frame this view will fill. */
    void leave(FaceView start,View frame){
        int[] a=place(start),b=place(frame);
        fromUnit=start.unit();fromX=a[0]-b[0]+start.originX();fromY=a[1]-b[1]+start.originY();
        fromBottom=start.peek()?a[1]-b[1]+start.getHeight():frame.getHeight();
        from=start.pose();fromInk=start.inkColor();fromMouth=!start.peek();ready=true;
    }
    /** Shows the still icon under Android's launch screen, so that nothing else can appear between the two. */
    void hold(){held=true;}
    /** Android hands over its icon: its window position and the width of its visible square. */
    void release(int[] at,int width){
        if(!held||run==null)return;
        int[] b=place(this);leaveIcon(at[0]-b[0],at[1]-b[1],width);ready=true;release();
    }
    void release(){if(held){held=false;invalidate();}}
    /** The width of the visible square and its position, relative to this view. */
    void leaveIcon(float x,float y,float width){fromX=x;fromY=y;fromUnit=width/128f;}
    void start(long duration,Step step,Runnable begun,Runnable settled){
        this.step=step;this.begun=begun;this.settled=settled;
        run=ValueAnimator.ofFloat(0f,1f);run.setDuration(duration);run.setInterpolator(new android.view.animation.DecelerateInterpolator(1.3f));
        run.addUpdateListener(a->{progress=(Float)a.getAnimatedValue();if(this.step!=null)this.step.at(progress);invalidate();});
        run.addListener(new android.animation.AnimatorListenerAdapter(){@Override public void onAnimationEnd(android.animation.Animator done){finish();}});
        getViewTreeObserver().addOnPreDrawListener(this);
    }
    /** Both places are known only once the arriving page is laid out: the movement starts on that very frame. */
    @Override public boolean onPreDraw(){
        if(run==null){getViewTreeObserver().removeOnPreDrawListener(this);return true;}
        if(getWidth()==0||goal.getHeight()==0||!UiMotion.allowed(this)){finish();return true;}
        int[] a=place(goal),b=place(this);
        goalUnit=goal.unit();goalX=a[0]-b[0]+goal.originX();goalY=a[1]-b[1]+goal.originY();
        goalBottom=goal.peek()?a[1]-b[1]+goal.getHeight():getHeight();
        if(!ready){
            // Before Android 12 the launch picture is centred on the whole window.
            View window=getRootView();float width=BrandUi.dp(getContext(),144);leaveIcon((window.getWidth()-width)/2f-b[0],(window.getHeight()-width)/2f-b[1],width);ready=true;
        }
        if(step!=null)step.at(0f);
        begin();if(held)return true;
        getViewTreeObserver().removeOnPreDrawListener(this);run.start();return true;
    }
    private void begin(){Runnable once=begun;begun=null;if(once!=null)once.run();}
    /** Every way out ends here, exactly once: finished, interrupted, or never started. */
    void finish(){
        ValueAnimator last=run;run=null;step=null;
        if(last==null)return;
        if(getViewTreeObserver().isAlive())getViewTreeObserver().removeOnPreDrawListener(this);
        last.cancel();begin();
        ViewGroup parent=(ViewGroup)getParent();if(parent!=null)parent.removeView(this);
        Runnable once=settled;settled=null;if(once!=null)once.run();
    }
    private static float between(float a,float b,float t){return a+(b-a)*t;}
    @Override protected void onDraw(Canvas canvas){
        if(!ready||goalUnit==0f)return;
        float t=progress;int colour=ground.getAsInt();
        if(opening)drawIcon(canvas,t,colour);
        else{
            // Coming home, the ground is complete before the words appear on it. Leaving, it moves once they are gone.
            fill.setColor(colour);canvas.drawRect(0,0,getWidth(),between(fromBottom,goalBottom,UiMotion.clamp(goal.peek()?(t-0.18f)/0.82f:t/0.65f)),fill);
        }
        float unit=between(fromUnit,goalUnit,t),x=between(fromX,goalX,t),y=between(fromY,goalY,t);
        float[] to=goal.pose(),now=new float[18];for(int i=0;i<18;i++)now[i]=between(from[i],to[i],t);
        ink.setColor((Integer)mix.evaluate(t,fromInk,goal.inkColor()));ink.setStrokeWidth(between(opening?ICON_STROKE:FaceView.STROKE,FaceView.STROKE,t)*unit);
        FaceView.feature(canvas,ink,path,now,0,x,y,unit);FaceView.feature(canvas,ink,path,now,6,x,y,unit);
        // A band has no room for the mouth: it goes first and comes back last.
        float mouth=fromMouth?goal.peek()?UiMotion.clamp(1f-2.2f*t):1f:goal.peek()?0f:UiMotion.clamp((t-0.5f)*2f);
        if(mouth>0f){ink.setAlpha(Math.round(255*mouth));FaceView.feature(canvas,ink,path,now,12,x,y,unit);}
    }
    /** The shield grows until it is the page itself, then the page underneath appears. */
    private void drawIcon(Canvas canvas,float t,int colour){
        if(t>=GROWN){fill.setColor(colour);fill.setAlpha(Math.round(255*(1f-(t-GROWN)/(1f-GROWN))));canvas.drawRect(0,0,getWidth(),getHeight(),fill);return;}
        canvas.drawColor(color(R.color.pepouze_primary));
        float k=t/GROWN,covers=Math.max(getHeight()/2f/24f,getWidth()/2f/26f),scale=between(fromUnit,Math.max(covers,fromUnit),(float)Math.pow(k,2.2));
        int saved=canvas.save();
        canvas.translate(between(fromX+64*fromUnit,getWidth()/2f,k),between(fromY+ICON_CENTRE_Y*fromUnit,getHeight()/2f,k));canvas.scale(scale,scale);canvas.translate(-64,-ICON_CENTRE_Y);
        fill.setColor((Integer)mix.evaluate(k,color(R.color.visage_active_bg),colour));canvas.drawPath(shield,fill);
        if(k<0.6f){fill.setColor(color(R.color.visage_active_ring));fill.setAlpha(Math.round(255*(1f-k/0.6f)));canvas.drawPath(half,fill);}
        canvas.restoreToCount(saved);
    }
}
