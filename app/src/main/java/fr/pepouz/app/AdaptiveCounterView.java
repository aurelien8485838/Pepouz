package fr.pepouz.app;

import android.content.Context;
import android.text.TextPaint;
import android.util.TypedValue;
import android.view.Gravity;
import android.widget.TextView;

/** Remeasure only when Android lays out the view; never poll or resize the DNS engine. */
final class AdaptiveCounterView extends TextView {
    private final TextPaint measurement=new TextPaint();
    private final boolean allowCompact;
    private final int[] sizes;
    private String exact="",compact="";
    private float scale=1f;
    AdaptiveCounterView(Context context,boolean allowCompact){
        super(context);
        this.allowCompact=allowCompact;
        // Home reads as one line with its label; Activity shows the number as the subject of the page.
        sizes=allowCompact?new int[]{34,30,28,24}:new int[]{104,88,72,56,44,36,32,28,24};
        setTextColor(context.getColor(R.color.pepouz_onsurface));
        setGravity(Gravity.START);setIncludeFontPadding(false);
        int pad=BrandUi.dp(context,4);
        setPadding(0,pad,0,pad);
        setTypeface(BrandUi.font(context,true));
        setTextSize(sizes[0]);
    }
    void show(long value){
        // The interface is French on every phone, figures included.
        java.util.Locale locale=java.util.Locale.FRENCH;
        exact=value<0?getContext().getString(R.string.ui_count_missing):CounterDisplay.exact(value,locale);
        compact=value<0?exact:CounterDisplay.compact(value,locale);
        setContentDescription(exact);
        requestLayout();
    }
    /** A smaller Home shrinks its figure with its words. */
    void scale(float value){if(scale!=value){scale=value;requestLayout();}}
    String exact(){return exact;}
    private float pixels(int sp){
        return scale*TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP,sp,getResources().getDisplayMetrics());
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
        for(int sp:sizes){
            if(fits(exact,sp,width)){size=sp;fitted=true;break;}
        }
        if(!fitted&&allowCompact&&!exact.equals(compact)){
            for(int sp:sizes){
                if(fits(compact,sp,width)){display=compact;size=sp;break;}
            }
        }
        // Never ellipsize. If even the minimum accessible size does not fit,
        // allow the exact number to wrap rather than hide digits.
        if(!android.text.TextUtils.equals(getText(),display))setText(display);
        if(getTextSize()!=pixels(size))setTextSize(TypedValue.COMPLEX_UNIT_PX,pixels(size));
        super.onMeasure(widthSpec,heightSpec);
    }
}
