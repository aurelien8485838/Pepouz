package fr.bloquepub.app;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.view.View;
import android.widget.LinearLayout;
import java.util.function.IntConsumer;

/** Blocked advertising for the last seven days: one bar a day, each one a button that names its day and its number. */
final class WeekView extends LinearLayout {
    private final Day[] days=new Day[DayCounts.DAYS];
    private float filled=1f;
    private ValueAnimator fill;
    WeekView(Context context,IntConsumer picked){
        super(context);setGravity(android.view.Gravity.BOTTOM);
        for(int i=0;i<days.length;i++){
            final int index=i;days[i]=new Day(context);days[i].setOnClickListener(v->picked.accept(index));
            addView(days[i],new LayoutParams(0,-2,1f));
        }
    }
    void show(long[] values,int selected,String[] names,CharSequence[] spoken){
        long most=1;for(long v:values)most=Math.max(most,v);
        for(int i=0;i<days.length;i++)days[i].show(values[i],values[i]<=0?0f:values[i]/(float)most,i==selected,names[i],spoken[i]);
    }
    /** Grows once when the page opens. The figures are complete from the first frame. */
    void enter(){
        stop();if(!UiMotion.allowed(this))return;
        fill=ValueAnimator.ofFloat(0f,1f);fill.setDuration(UiMotion.FELT_MS);fill.setInterpolator(new android.view.animation.DecelerateInterpolator());
        fill.addUpdateListener(a->fill((Float)a.getAnimatedValue()));fill.start();
    }
    void stop(){if(fill!=null){fill.cancel();fill=null;}fill(1f);}
    private void fill(float value){if(filled==value)return;filled=value;for(Day d:days)d.invalidate();}
    @Override protected void onDetachedFromWindow(){stop();super.onDetachedFromWindow();}

    private final class Day extends View {
        private final Paint bar=new Paint(Paint.ANTI_ALIAS_FLAG),words=new Paint(Paint.ANTI_ALIAS_FLAG);
        private long value=Long.MIN_VALUE;
        private float share;
        private String name="",number="";
        Day(Context context){
            super(context);words.setTextAlign(Paint.Align.CENTER);setFocusable(true);
            // The three-letter names keep their column on a narrow phone, whatever the text size.
            setMinimumHeight(BrandUi.dp(context,176));
        }
        void show(long value,float share,boolean selected,String name,CharSequence spoken){
            if(this.value==value&&this.share==share&&isSelected()==selected&&this.name.equals(name))return;
            this.value=value;this.share=share;this.name=name;setSelected(selected);setContentDescription(spoken);
            number=value<0?getContext().getString(R.string.ui_count_missing):CounterDisplay.compact(value,java.util.Locale.FRENCH);invalidate();
        }
        @Override protected void onMeasure(int width,int height){setMeasuredDimension(MeasureSpec.getSize(width),getSuggestedMinimumHeight());}
        @Override protected void onFocusChanged(boolean gained,int direction,android.graphics.Rect previous){super.onFocusChanged(gained,direction,previous);invalidate();}
        private void write(Canvas canvas,String text,float baseline,boolean strong){
            words.setTypeface(BrandUi.font(getContext(),strong));words.setColor(getContext().getColor(strong?R.color.pepouze_onsurface:R.color.pepouze_onsurfacevariant));
            words.setTextSize(android.util.TypedValue.applyDimension(android.util.TypedValue.COMPLEX_UNIT_SP,15,getResources().getDisplayMetrics()));
            float room=getWidth()-dp(2),wide=words.measureText(text);if(wide>room)words.setTextSize(words.getTextSize()*room/wide);
            canvas.drawText(text,getWidth()/2f,baseline,words);
        }
        private float dp(float x){return x*getResources().getDisplayMetrics().density;}
        @Override protected void onDraw(Canvas canvas){
            boolean chosen=isSelected();float low=getHeight()-dp(30),top=dp(28),tall=low-top,side=dp(4),radius=dp(10);
            // A day without a block keeps a thin line: seen as a day, never as a value. An unknown day keeps nothing.
            if(value>=0){
                float height=Math.max(dp(3),tall*share*filled),r=Math.min(radius,height/2f);
                bar.setStyle(Paint.Style.FILL);bar.setColor(getContext().getColor(chosen?R.color.pepouze_primary:R.color.visage_day));
                canvas.drawRoundRect(side,low-height,getWidth()-side,low,r,r,bar);
                // The number sits on its bar.
                if(chosen)write(canvas,number,low-height-dp(8),true);
            }else if(chosen)write(canvas,number,low-dp(8),true);
            write(canvas,name,getHeight()-dp(8),chosen);
            if(isFocused()){bar.setStyle(Paint.Style.STROKE);bar.setStrokeWidth(dp(3));bar.setColor(getContext().getColor(R.color.pepouze_onsurface));canvas.drawRoundRect(dp(2),dp(2),getWidth()-dp(2),getHeight()-dp(2),radius,radius,bar);}
        }
        @Override public CharSequence getAccessibilityClassName(){return android.widget.Button.class.getName();}
    }
}
