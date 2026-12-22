package fr.bloquepub.app;

import android.content.Context;
import android.text.TextPaint;
import android.util.TypedValue;
import android.view.Gravity;
import android.widget.TextView;

/** Remeasure only when Android lays out the view; never poll or resize the DNS engine. */
final class AdaptiveCounterView extends TextView {
    private final TextPaint measurement=new TextPaint();
    private final boolean allowCompact;
    private static final int[] SIZES={44,36,32,28,24};
    private String exact="",compact="";
    AdaptiveCounterView(Context context,boolean allowCompact){
        super(context);
        this.allowCompact=allowCompact;
        setTextColor(context.getColor(R.color.pepouze_onsurface));
        setGravity(Gravity.CENTER);
        int pad=BrandUi.dp(context,4);
        setPadding(0,pad,0,pad);
        setTypeface(getTypeface(),android.graphics.Typeface.BOLD);
        setTextSize(SIZES[0]);
    }
    void show(long value){
        java.util.Locale locale=getResources().getConfiguration().getLocales().get(0);
        exact=value<0?getContext().getString(R.string.ui_count_missing):CounterDisplay.exact(value,locale);
        compact=value<0?exact:CounterDisplay.compact(value,locale);
        setContentDescription(exact);
        requestLayout();
    }
    private float pixels(int sp){
        return TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP,sp,getResources().getDisplayMetrics());
    }
    private boolean fits(String value,int sp,int width){
        measurement.setTextSize(pixels(sp));
        return measurement.measureText(value)<=width;
    }
    @Override protected void onMeasure(int widthSpec,int heightSpec){
        int width=MeasureSpec.getMode(widthSpec)==MeasureSpec.UNSPECIFIED?Integer.MAX_VALUE:
            Math.max(0,MeasureSpec.getSize(widthSpec)-getCompoundPaddingLeft()-getCompoundPaddingRight());
        measurement.set(getPaint());
        String display=exact;
        int size=24;
        boolean fitted=false;
        for(int sp:SIZES){
            if(fits(exact,sp,width)){size=sp;fitted=true;break;}
        }
        if(!fitted&&allowCompact&&!exact.equals(compact)){
            for(int sp:SIZES){
                if(fits(compact,sp,width)){display=compact;size=sp;break;}
            }
        }
        // Never ellipsize. If even the minimum accessible size does not fit,
        // allow the exact number to wrap rather than hide digits.
        if(!android.text.TextUtils.equals(getText(),display))setText(display);
        if(getTextSize()!=pixels(size))setTextSize(size);
        super.onMeasure(widthSpec,heightSpec);
    }
}
