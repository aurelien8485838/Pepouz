package fr.bloquepub.app;

import android.app.Activity;
import android.app.Dialog;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** One native bottom sheet for every confirmation. Closing it any other way never runs an action. */
final class Sheet {
    private Sheet(){}
    static Dialog show(Activity a,CharSequence title,CharSequence message,View body,int yes,Runnable accept,int no,Runnable refuse){
        Dialog dialog=new Dialog(a,R.style.PepouzSheet);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        LinearLayout content=new LinearLayout(a);content.setOrientation(LinearLayout.VERTICAL);
        int side=BrandUi.dp(a,24);content.setPadding(side,BrandUi.dp(a,28),side,BrandUi.dp(a,20));
        TextView heading=BrandUi.text(a,title,30,Gravity.START);BrandUi.heading(heading);BrandUi.fit(heading,30,BrandUi.sheetColumn(a));content.addView(heading);
        if(message!=null){
            TextView words=BrandUi.text(a,message,18,Gravity.START);words.setLineSpacing(0,1.12f);words.setTextIsSelectable(false);content.addView(words);
        }
        if(body!=null){
            LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.topMargin=BrandUi.dp(a,12);content.addView(body,lp);
        }
        if(yes!=0)BrandUi.button(content,a.getString(yes),()->{dialog.dismiss();if(accept!=null)accept.run();},0,true);
        if(no!=0){
            Button quiet=BrandUi.button(content,a.getString(no),()->{dialog.dismiss();if(refuse!=null)refuse.run();},0,false);
            BrandUi.quiet(quiet);
        }
        ScrollView scroll=new ScrollView(a);scroll.addView(content);
        GradientDrawable surface=new GradientDrawable();float r=BrandUi.dp(a,32);
        surface.setColor(a.getColor(R.color.pepouze_surface));surface.setCornerRadii(new float[]{r,r,r,r,0,0,0,0});
        scroll.setBackground(surface);scroll.setClipToOutline(true);
        // The transparent window covers the screen, so the white surface reaches its very bottom.
        FrameLayout frame=new FrameLayout(a);frame.setOnClickListener(v->dialog.cancel());frame.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        scroll.setClickable(true);
        int wide=a.getResources().getConfiguration().screenWidthDp>=720?BrandUi.dp(a,680):FrameLayout.LayoutParams.MATCH_PARENT;
        FrameLayout.LayoutParams place=new FrameLayout.LayoutParams(wide,FrameLayout.LayoutParams.WRAP_CONTENT,Gravity.BOTTOM|Gravity.CENTER_HORIZONTAL);place.topMargin=BrandUi.dp(a,24);
        frame.addView(scroll,place);dialog.setContentView(frame);
        Window window=dialog.getWindow();
        if(window!=null){
            window.setLayout(WindowManager.LayoutParams.MATCH_PARENT,WindowManager.LayoutParams.MATCH_PARENT);
            window.setStatusBarColor(0);window.setNavigationBarColor(a.getColor(Build.VERSION.SDK_INT>=27?R.color.pepouze_surface:R.color.pepouze_primary));
            if(Build.VERSION.SDK_INT>=27)window.getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        }
        if(Build.VERSION.SDK_INT>=28)scroll.setAccessibilityPaneTitle(title);
        if(window!=null&&!UiMotion.wanted(a))window.setWindowAnimations(0);
        dialog.show();
        return dialog;
    }
}
