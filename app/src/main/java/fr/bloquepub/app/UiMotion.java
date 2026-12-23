package fr.bloquepub.app;

import android.animation.ValueAnimator;
import android.content.Context;
import android.os.Build;
import android.os.PowerManager;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.animation.DecelerateInterpolator;

/** Finite, view-owned transitions. No callbacks, polling or retained context. */
final class UiMotion {
    static final long STATUS_MS=240L, PAGE_MS=220L, FELT_MS=460L, GROUND_MS=320L, TRAVEL_MS=360L, OPEN_MS=480L, GLANCE_MS=480L, HANDOVER_MS=250L;
    private static final String CHOICE="motion";
    private static volatile Boolean wanted;
    private UiMotion() {}
    /** The choice made in Settings; on by default, read once. */
    static boolean wanted(Context context){
        Boolean known=wanted;
        if(known==null)wanted=known=context.getSharedPreferences("bp",0).getBoolean(CHOICE,true);
        return known;
    }
    static void want(Context context,boolean on){
        wanted=on;context.getSharedPreferences("bp",0).edit().putBoolean(CHOICE,on).apply();
    }
    /** Android itself asks for no motion: its own setting, or battery saver. */
    static boolean systemAllows(Context context){
        if(!ValueAnimator.areAnimatorsEnabled())return false;
        PowerManager power=(PowerManager)context.getSystemService(Context.POWER_SERVICE);
        return power!=null&&!power.isPowerSaveMode();
    }
    static boolean possible(Context context){return wanted(context)&&systemAllows(context);}
    static void reset(View view){
        if(view==null)return;
        view.animate().cancel();
        view.setAlpha(1f);view.setTranslationY(0f);
    }
    static boolean allowed(View view){
        return view.isShown()&&view.isAttachedToWindow()&&possible(view.getContext());
    }
    static void enterPage(View view){
        reset(view);
        if(!allowed(view))return;
        // Small displacement only: no transient reduction of text contrast.
        view.setTranslationY(BrandUi.dp(view.getContext(),4));
        view.animate().translationY(0f).setDuration(PAGE_MS).setInterpolator(new DecelerateInterpolator()).start();
    }
    /** One light touch confirming an observed change. Android's own vibration setting still decides. */
    static void felt(View view){
        if(allowed(view))view.performHapticFeedback(Build.VERSION.SDK_INT>=30?HapticFeedbackConstants.CONFIRM:HapticFeedbackConstants.VIRTUAL_KEY);
    }
    static float clamp(float value){return Math.max(0f,Math.min(1f,value));}
    static float eased(float value){float k=clamp(value);return k*k*(3f-2f*k);}
}
