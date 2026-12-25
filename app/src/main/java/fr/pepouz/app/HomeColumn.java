package fr.pepouz.app;

import android.content.Context;
import android.util.TypedValue;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Home and the first page: a column given exactly the visible height, which fits its face and its words inside. */
final class HomeColumn extends LinearLayout {
    private FaceView face;
    private AdaptiveCounterView counter;
    private TextView[] words;
    private float[] sizes;
    private String fitted="";
    HomeColumn(Context c){super(c);setOrientation(VERTICAL);}
    /** Without a counter on the first page. Called once everything is in place: the sizes found now are the ones wanted when there is room. */
    void fit(FaceView face,AdaptiveCounterView counter,TextView... words){
        this.face=face;this.counter=counter;this.words=words;sizes=new float[words.length];
        for(int i=0;i<words.length;i++)sizes[i]=words[i].getTextSize();
    }
    @Override protected void onMeasure(int widthSpec,int heightSpec){
        if(words!=null&&MeasureSpec.getMode(heightSpec)!=MeasureSpec.UNSPECIFIED){
            int width=MeasureSpec.getSize(widthSpec),height=MeasureSpec.getSize(heightSpec);
            // The search runs again only when something changed: resizing text asks Android for one more pass.
            StringBuilder now=new StringBuilder().append(width).append('x').append(height);
            if(counter!=null)now.append(counter.exact());
            for(TextView v:words)now.append('|').append(v.getVisibility()).append(v.getText());
            if(!now.toString().equals(fitted)){fitted=now.toString();search(width,height);}
        }
        super.onMeasure(widthSpec,heightSpec);
    }
    private void search(int width,int height){
        int room=height-getPaddingTop()-getPaddingBottom()-((LayoutParams)face.getLayoutParams()).bottomMargin;
        HomeFit fit=HomeFit.of(room,face.wanted(width),BrandUi.dp(getContext(),132),BrandUi.dp(getContext(),40),scale->{
            resize(scale);int total=0;
            for(int i=0;i<getChildCount();i++){
                View v=getChildAt(i);if(v==face||v.getVisibility()==GONE)continue;
                measureChildWithMargins(v,MeasureSpec.makeMeasureSpec(width,MeasureSpec.EXACTLY),0,MeasureSpec.makeMeasureSpec(0,MeasureSpec.UNSPECIFIED),0);
                LayoutParams lp=(LayoutParams)v.getLayoutParams();total+=v.getMeasuredHeight()+lp.topMargin+lp.bottomMargin;
            }
            return total;
        });
        resize(fit.scale);face.getLayoutParams().height=fit.face;
    }
    private void resize(float scale){
        for(int i=0;i<words.length;i++)if(words[i].getTextSize()!=sizes[i]*scale)words[i].setTextSize(TypedValue.COMPLEX_UNIT_PX,sizes[i]*scale);
        if(counter!=null)counter.scale(scale);
    }
}
