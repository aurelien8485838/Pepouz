package fr.bloquepub.app;

import android.animation.ValueAnimator;
import android.content.Context;
import android.os.PowerManager;
import android.view.View;
import android.view.animation.DecelerateInterpolator;

/** Finite, view-owned transitions. No callbacks, polling or retained context. */
final class UiMotion {
    static final long STATUS_MS=240L, PAGE_MS=220L, FELT_MS=460L, GROUND_MS=320L;
    private UiMotion() {}
    static void reset(View view){
        if(view==null)return;
        view.animate().cancel();
        view.setAlpha(1f);view.setTranslationY(0f);
    }
    static boolean allowed(View view){
        if(!view.isShown()||!view.isAttachedToWindow()||!ValueAnimator.areAnimatorsEnabled())return false;
        PowerManager power=(PowerManager)view.getContext().getSystemService(Context.POWER_SERVICE);
        return power!=null&&!power.isPowerSaveMode();
    }
    static void statusChanged(View view){
        reset(view);
        if(!allowed(view))return;
        // Animate only the new emblem; the text and actual state stay immediate.
        view.setAlpha(0.90f);
        view.animate().alpha(1f).setDuration(STATUS_MS).setInterpolator(new DecelerateInterpolator()).start();
    }
    static void enterPage(View view){
        reset(view);
        if(!allowed(view))return;
        // Small displacement only: no transient reduction of text contrast.
        view.setTranslationY(BrandUi.dp(view.getContext(),4));
        view.animate().translationY(0f).setDuration(PAGE_MS).setInterpolator(new DecelerateInterpolator()).start();
    }
}
