package fr.bloquepub.app;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.graphics.drawable.StateListDrawable;
import android.os.Build;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Shared native UI styling. No retained Activity, bitmap, dependency or polling. */
final class BrandUi {
    // Approved UI/UX workshop 2: minimum, not a fixed height.
    static final int BUTTON_MIN_HEIGHT_DP = 52;
    static final int PRIMARY_MIN_HEIGHT_DP = 64;
    static final int BUTTON_RADIUS_DP = 32;
    static final int CARD_RADIUS_DP = 24;
    static final int CARD_PADDING_DP = 16;
    static final int CARD_GAP_DP = 8;
    private static final int TEXT_PADDING_DP = 4;
    enum ButtonStyle { PRIMARY, SECONDARY, DESTRUCTIVE }
    private BrandUi() {}
    static int dp(Context c, int value) { return Math.round(value * c.getResources().getDisplayMetrics().density); }
    static LinearLayout content(ScrollView scroll) {
        Context c = scroll.getContext();
        scroll.setFillViewport(true);
        scroll.setId(R.id.ui_scroll);
        scroll.setBackgroundColor(c.getColor(R.color.pepouze_background));
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        int width = c.getResources().getConfiguration().screenWidthDp;
        int pad = dp(c, width > 0 && width < 360 ? 16 : 24);
        l.setPadding(pad, pad, pad, pad);l.setClipToPadding(false);
        // Configuration changes recreate both activities. On wide screens keep a readable column.
        scroll.addView(l, new FrameLayout.LayoutParams(width >= 720 ? dp(c, 680) : -1, -2, Gravity.CENTER_HORIZONTAL));
        return l;
    }
    /** One embedded open-licence family; Android falls back by itself for missing glyphs. */
    static Typeface font(Context c, boolean bold) {
        Typeface family = c.getResources().getFont(R.font.gabarito);
        return bold ? Typeface.create(family, Typeface.BOLD) : family;
    }
    static void heading(TextView v) {
        v.setTypeface(font(v.getContext(), true));
        v.setGravity(Gravity.START);
        if (Build.VERSION.SDK_INT >= 28) v.setAccessibilityHeading(true);
    }
    static TextView heading(LinearLayout parent, int label) {
        Context c = parent.getContext();
        TextView v = new TextView(c);
        // One large title per page; quiet accent labels introduce its groups.
        boolean page = label == R.string.ui_tab_protection || label == R.string.ui_tab_activity || label == R.string.ui_tab_settings;
        v.setText(label); v.setTextSize(page ? 40 : 22);
        v.setTextColor(c.getColor(R.color.pepouze_onsurface));
        v.setPadding(0, dp(c, page ? 8 : 24), 0, dp(c, page ? 8 : 4)); heading(v);
        parent.addView(v, new LinearLayout.LayoutParams(-1, -2));
        return v;
    }
    static GradientDrawable shape(Context c, int color, int radius) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(c.getColor(color)); d.setCornerRadius(dp(c, radius)); return d;
    }
    /** Text uses sp; callers retain the original hierarchy and alignment. */
    static TextView text(Context c, CharSequence label, int sizeSp, int gravity) {
        TextView t = new TextView(c);
        t.setText(label); t.setTextSize(sizeSp); t.setTypeface(font(c, false)); t.setTextColor(c.getColor(R.color.pepouze_onsurface));
        t.setGravity(gravity); t.setPadding(0, dp(c, TEXT_PADDING_DP), 0, dp(c, TEXT_PADDING_DP));
        return t;
    }
    /** A non-interactive surface owns its drawable; changing its fill preserves its outline and padding. */
    static final class Card extends LinearLayout {
        private final GradientDrawable surface;
        Card(Context c, int color) {
            super(c);
            setOrientation(LinearLayout.VERTICAL);
            surface = shape(c, color, CARD_RADIUS_DP);
            // Visage: groups are separated by space and headings, never by a frame.
            setBackground(surface);
            int pad = dp(c, CARD_PADDING_DP);
            setPadding(0, pad / 2, 0, pad / 2);
        }
        void setSurfaceColor(int color) { surface.setColor(getContext().getColor(color)); }
    }
    static Card card(LinearLayout parent, int color) {
        Context c = parent.getContext();
        Card card = new Card(c, color);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(c, CARD_GAP_DP);
        parent.addView(card, lp);
        return card;
    }
    static Button button(LinearLayout parent, String label, Runnable action, int icon, boolean primary) {
        return button(parent, label, action, icon, primary ? ButtonStyle.PRIMARY : ButtonStyle.SECONDARY);
    }
    static Button button(LinearLayout parent, String label, Runnable action, int icon, ButtonStyle style) {
        Context c = parent.getContext(); Button b = new Button(c);
        boolean primary = style == ButtonStyle.PRIMARY;
        boolean destructive = style == ButtonStyle.DESTRUCTIVE;
        int fg = destructive ? R.color.pepouze_error : primary ? R.color.pepouze_onprimary : R.color.pepouze_onsurface;
        // Visage: a row leads somewhere (chevron, no frame); a tonal pill acts immediately.
        boolean row = style == ButtonStyle.SECONDARY && icon != 0;
        int bg = primary ? R.color.pepouze_primary : row || destructive ? R.color.pepouze_surface : R.color.pepouze_primarycontainer;
        int radius = BUTTON_RADIUS_DP;
        b.setText(label); b.setTextSize(row ? 20 : 18); b.setAllCaps(false);
        b.setTypeface(font(c, !row)); b.setLetterSpacing(0f);
        b.setSingleLine(false); b.setMaxLines(Integer.MAX_VALUE); b.setMinHeight(dp(c, BUTTON_MIN_HEIGHT_DP)); b.setMinimumHeight(dp(c, BUTTON_MIN_HEIGHT_DP));
        b.setGravity(Gravity.CENTER_VERTICAL | (row ? Gravity.START : Gravity.CENTER_HORIZONTAL));
        if (primary) { b.setMinHeight(dp(c, PRIMARY_MIN_HEIGHT_DP)); b.setMinimumHeight(dp(c, PRIMARY_MIN_HEIGHT_DP)); }
        b.setTextColor(new ColorStateList(new int[][]{new int[]{-android.R.attr.state_enabled},new int[]{}},
                new int[]{c.getColor(R.color.pepouze_onsurfacevariant), c.getColor(fg)}));
        b.setBackgroundTintList(null); b.setStateListAnimator(null);
        StateListDrawable states = new StateListDrawable();
        GradientDrawable disabled = shape(c, R.color.pepouze_background, radius);
        disabled.setStroke(dp(c, 1), c.getColor(R.color.pepouze_onsurfacevariant));
        states.addState(new int[]{-android.R.attr.state_enabled}, disabled);
        GradientDrawable focused = shape(c, bg, radius);
        focused.setStroke(dp(c, 3), c.getColor(fg));
        states.addState(new int[]{android.R.attr.state_focused}, focused);
        GradientDrawable normal = shape(c, bg, radius);
        if (destructive) normal.setStroke(dp(c, 1), c.getColor(R.color.pepouze_error));
        states.addState(new int[]{}, normal);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf((c.getColor(fg) & 0x00ffffff) | 0x20000000), states, null));
        b.setPadding(row ? 0 : dp(c, 20), dp(c, 12), row ? 0 : dp(c, 20), dp(c, 12));
        if (icon != 0) { b.setCompoundDrawablesRelativeWithIntrinsicBounds(row ? 0 : icon, 0, row ? R.drawable.ic_pepouze_chevron : 0, 0); b.setCompoundDrawablePadding(dp(c, 12)); b.setCompoundDrawableTintList(b.getTextColors()); }
        b.setOnClickListener(v -> action.run());
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2); lp.topMargin = dp(c, primary ? 16 : row ? 0 : 8); parent.addView(b, lp);
        return b;
    }
    /** Repaint one full-width action in the colours of the current state. */
    static void paint(Button b, int bg, int ink) {
        // Read the state now: a drawable swapped while the button changes state must never keep the old look.
        Context c = b.getContext(); boolean enabled = b.isEnabled();
        GradientDrawable off = new GradientDrawable(); off.setCornerRadius(dp(c, BUTTON_RADIUS_DP)); off.setStroke(dp(c, 2), bg);
        GradientDrawable focused = new GradientDrawable(); focused.setCornerRadius(dp(c, BUTTON_RADIUS_DP)); focused.setColor(bg); focused.setStroke(dp(c, 4), ink);
        GradientDrawable on = new GradientDrawable(); on.setCornerRadius(dp(c, BUTTON_RADIUS_DP)); on.setColor(bg);
        StateListDrawable states = new StateListDrawable();
        if (enabled) states.addState(new int[]{android.R.attr.state_focused}, focused);
        states.addState(new int[]{}, enabled ? on : off);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf((ink & 0x00ffffff) | 0x30000000), states, null));
        b.setTextColor(enabled ? ink : bg);
    }
    /** Four labeled shortcuts, no separate click layer or fixed text height. */
    static void shortcuts(LinearLayout parent,int[] labels,int[] icons,Runnable[] actions){
        Context c=parent.getContext();
        if(labels.length!=4||icons.length!=4||actions.length!=4)throw new IllegalArgumentException("four shortcuts");
        android.content.res.Configuration config=c.getResources().getConfiguration();
        // Prefer one column when available width or enlarged text makes two columns cramped.
        int columns=config.screenWidthDp>=360&&config.fontScale<1.3f?2:1;
        for(int i=0;i<labels.length;i+=columns){
            LinearLayout row=new LinearLayout(c);row.setOrientation(LinearLayout.HORIZONTAL);
            LinearLayout.LayoutParams rowParams=new LinearLayout.LayoutParams(-1,-2);
            if(i+columns==labels.length)rowParams.bottomMargin=dp(c,CARD_GAP_DP);
            parent.addView(row,rowParams);
            for(int j=0;j<columns;j++){
                int index=i+j;
                Button b=button(row,c.getString(labels[index]),actions[index],0,false);
                b.setMinimumWidth(0);b.setMinWidth(0);b.setGravity(Gravity.CENTER);
                b.setCompoundDrawablesRelativeWithIntrinsicBounds(0,icons[index],0,0);
                b.setCompoundDrawableTintList(b.getTextColors());b.setCompoundDrawablePadding(dp(c,4));
                b.setPadding(dp(c,8),dp(c,12),dp(c,8),dp(c,12));
                b.setMinHeight(dp(c,80));b.setMinimumHeight(dp(c,80));
                LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(0,-2,1f);
                lp.topMargin=dp(c,CARD_GAP_DP);if(j>0)lp.setMarginStart(dp(c,CARD_GAP_DP));
                b.setLayoutParams(lp);
            }
        }
    }
    /** One native, labeled, keyboard-focusable control per main destination. */
    static Button navigationButton(LinearLayout parent,int label,int icon,Runnable action){
        Context c=parent.getContext();Button b=new Button(c);
        int ink=c.getColor(R.color.pepouze_onsurface),selectedInk=c.getColor(R.color.pepouze_onprimarycontainer);
        b.setText(label);b.setTextSize(12);b.setAllCaps(false);b.setLetterSpacing(0f);
        b.setSingleLine(false);b.setMaxLines(Integer.MAX_VALUE);b.setGravity(Gravity.CENTER);
        b.setTypeface(Typeface.create("sans-serif-medium",Typeface.NORMAL));
        b.setMinimumWidth(0);b.setMinWidth(0);b.setMinimumHeight(dp(c,48));b.setMinHeight(dp(c,48));
        b.setBackgroundTintList(null);b.setStateListAnimator(null);
        StateListDrawable states=new StateListDrawable();
        for(boolean selected:new boolean[]{true,false}){
            int bg=selected?R.color.pepouze_primarycontainer:R.color.pepouze_surface;
            GradientDrawable focused=shape(c,bg,BUTTON_RADIUS_DP);focused.setStroke(dp(c,2),selected?selectedInk:ink);
            int selection=selected?android.R.attr.state_selected:-android.R.attr.state_selected;
            states.addState(new int[]{android.R.attr.state_focused,selection},focused);
            GradientDrawable normal=shape(c,bg,BUTTON_RADIUS_DP);
            if(selected)normal.setStroke(dp(c,1),selectedInk);
            states.addState(new int[]{selection},normal);
        }
        b.setBackground(new RippleDrawable(ColorStateList.valueOf((ink&0xffffff)|0x20000000),states,null));
        b.setTextColor(new ColorStateList(new int[][]{new int[]{android.R.attr.state_selected},new int[]{}},new int[]{selectedInk,ink}));
        b.setCompoundDrawablesRelativeWithIntrinsicBounds(0,icon,0,0);b.setCompoundDrawableTintList(b.getTextColors());
        b.setCompoundDrawablePadding(dp(c,2));b.setPadding(dp(c,2),dp(c,5),dp(c,2),dp(c,5));
        b.setOnClickListener(v->action.run());
        parent.addView(b,new LinearLayout.LayoutParams(0,-2,1f));
        return b;
    }
    /** A native button exposes an optional group without adding a screen or a gesture-only control. */
    static final class Section {
        final LinearLayout body;
        private final Button control;
        private final int title;
        private boolean expanded;
        Section(LinearLayout parent, int title, int icon) {
            Context c = parent.getContext();
            this.title = title;
            control = button(parent, c.getString(title),
                    () -> setExpanded(!expanded), icon == 0 ? R.drawable.ic_pepouze_expand : icon, false);
            body = card(parent, R.color.pepouze_surface);
            LinearLayout.LayoutParams lp = (LinearLayout.LayoutParams) body.getLayoutParams();
            lp.topMargin = dp(c, TEXT_PADDING_DP);
            body.setLayoutParams(lp);
            setExpanded(false);
        }
        boolean isExpanded() { return expanded; }
        void setExpanded(boolean value) {
            expanded = value;
            body.setVisibility(value ? View.VISIBLE : View.GONE);
            Context c = control.getContext();
            control.setCompoundDrawablesRelativeWithIntrinsicBounds(0, 0, value ? R.drawable.ic_pepouze_collapse : R.drawable.ic_pepouze_expand, 0);
            control.setContentDescription(c.getString(value ? R.string.ui_collapse : R.string.ui_expand, c.getString(title)));
        }
    }

}
