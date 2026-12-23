package fr.bloquepub.app;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.view.View;

/** Real share of blocked, allowed and failed requests in one session. The same values are written beside it. */
final class SessionBarView extends View {
    private final Paint paint=new Paint(Paint.ANTI_ALIAS_FLAG);
    private long total,blocked,failed;
    private float filled=1f;
    private android.animation.ValueAnimator fill;
    SessionBarView(Context context){super(context);setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);}
    void show(long total,long blocked,long failed){
        this.total=Math.max(0,total);this.blocked=Math.max(0,Math.min(blocked,this.total));
        this.failed=Math.max(0,Math.min(failed,this.total-this.blocked));invalidate();
    }
    /** Fills once when the page opens. The figures beside it are complete from the first frame. */
    void enter(){
        stop();if(!UiMotion.allowed(this))return;
        fill=android.animation.ValueAnimator.ofFloat(0f,1f);fill.setDuration(UiMotion.FELT_MS);fill.setInterpolator(new android.view.animation.DecelerateInterpolator());
        fill.addUpdateListener(a->{filled=(Float)a.getAnimatedValue();invalidate();});fill.start();
    }
    void stop(){if(fill!=null){fill.cancel();fill=null;}filled=1f;invalidate();}
    @Override protected void onDetachedFromWindow(){stop();super.onDetachedFromWindow();}
    @Override protected void onMeasure(int widthSpec,int heightSpec){setMeasuredDimension(MeasureSpec.getSize(widthSpec),BrandUi.dp(getContext(),48));}
    @Override protected void onDraw(Canvas canvas){
        float w=getWidth(),h=getHeight(),r=h/2f,a=total==0?0:filled*w*blocked/total,b=total==0?0:filled*w*failed/total;
        int save=canvas.save();
        android.graphics.Path clip=new android.graphics.Path();clip.addRoundRect(0,0,w,h,r,r,android.graphics.Path.Direction.CW);canvas.clipPath(clip);
        rect(canvas,0,w,R.color.visage_session_allowed);
        if(blocked>0)rect(canvas,0,a,R.color.visage_session_blocked);
        if(failed>0)rect(canvas,w-Math.max(b,BrandUi.dp(getContext(),3)),w,R.color.visage_session_failed);
        canvas.restoreToCount(save);
    }
    private void rect(Canvas canvas,float from,float to,int color){paint.setColor(getContext().getColor(color));canvas.drawRect(from,0,to,getHeight(),paint);}
}
