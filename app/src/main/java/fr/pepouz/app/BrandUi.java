package fr.pepouz.app;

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
    static int margin(Context c) {
        int width = c.getResources().getConfiguration().screenWidthDp;
        return dp(c, width > 0 && width < 360 ? 16 : 24);
    }
    /** Distance from the edge of the screen to the text: wide screens keep a centred, readable column. */
    static int side(Context c) {
        int width = c.getResources().getConfiguration().screenWidthDp;
        return margin(c) + (width >= 720 ? dp(c, (width - 680) / 2) : 0);
    }
    /** Usable width of the reading column, in pixels. */
    static int column(Context c) {
        int width = c.getResources().getConfiguration().screenWidthDp;
        return dp(c, width >= 720 ? 680 : width) - 2 * margin(c);
    }
    /** Usable width inside a bottom sheet, whose side margin is always 24 dp. */
    static int sheetColumn(Context c) {
        int width = c.getResources().getConfiguration().screenWidthDp;
        return dp(c, (width >= 720 ? 680 : width) - 48);
    }
    /** A short screen gets a smaller face and tighter spacing, so that every word stays in view. */
    static boolean shortScreen(Context c) { return c.getResources().getConfiguration().screenHeightDp < 640; }
    /** Enlarged text on a small screen: side-by-side blocks no longer fit and go one under the other. */
    static boolean narrow(Context c) {
        android.content.res.Configuration s = c.getResources().getConfiguration();
        return s.screenWidthDp / Math.max(1f, s.fontScale) < 260f;
    }
    /** Respects the chosen text size, but never cuts a word in two. */
    static void fit(TextView v, float sp, int width) {
        float wanted = android.util.TypedValue.applyDimension(android.util.TypedValue.COMPLEX_UNIT_SP, sp, v.getResources().getDisplayMetrics()), longest = 0;
        android.text.TextPaint paint = new android.text.TextPaint(v.getPaint()); paint.setTextSize(wanted);
        // Ordinary spaces only: Android counts a non-breaking space as "\\s", yet no line may end there.
        for (String word : v.getText().toString().split("[ \\n]+")) longest = Math.max(longest, paint.measureText(word));
        v.setTextSize(android.util.TypedValue.COMPLEX_UNIT_PX, longest > width && width > 0 ? wanted * width / longest * 0.98f : wanted);
    }
    /** The list fades out above the navigation instead of being cut; nothing fades under the coloured band. */
    static final class Page extends ScrollView {
        int ground;
        /** Home fits its height: it never scrolls, whatever the phone, the text size or the message. */
        final boolean still;
        Page(Context c, boolean still) {
            super(c); this.still = still; ground = c.getColor(R.color.pepouz_background); setVerticalFadingEdgeEnabled(true); setFadingEdgeLength(dp(c, 28));
            if (still) { setVerticalScrollBarEnabled(false); setOverScrollMode(View.OVER_SCROLL_NEVER); }
        }
        @Override protected float getTopFadingEdgeStrength() { return 0f; }
        @Override protected float getBottomFadingEdgeStrength() { return still ? 0f : super.getBottomFadingEdgeStrength(); }
        @Override public boolean onInterceptTouchEvent(android.view.MotionEvent e) { return !still && super.onInterceptTouchEvent(e); }
        @Override public boolean onTouchEvent(android.view.MotionEvent e) { return !still && super.onTouchEvent(e); }
        @Override protected void measureChildWithMargins(View child, int width, int usedWidth, int height, int usedHeight) {
            if (!still) { super.measureChildWithMargins(child, width, usedWidth, height, usedHeight); return; }
            child.measure(MeasureSpec.makeMeasureSpec(MeasureSpec.getSize(width), MeasureSpec.EXACTLY), MeasureSpec.makeMeasureSpec(MeasureSpec.getSize(height), MeasureSpec.EXACTLY));
        }
        // A plain colour lets Android draw the fade as one gradient, without an off-screen layer.
        @Override public int getSolidColor() { return ground; }
    }
    static LinearLayout content(ScrollView scroll) {
        Context c = scroll.getContext();
        scroll.setFillViewport(true);
        scroll.setId(R.id.ui_scroll);
        scroll.setBackgroundColor(c.getColor(R.color.pepouz_background));
        boolean still = scroll instanceof Page && ((Page) scroll).still;
        LinearLayout l = still ? new HomeColumn(c) : new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        int pad = margin(c), side = side(c);
        l.setPadding(side, pad, side, pad);l.setClipToPadding(false);
        // Configuration changes recreate both activities. The coloured band still reaches both edges.
        scroll.addView(l, new FrameLayout.LayoutParams(-1, -2));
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
        v.setBreakStrategy(android.graphics.text.LineBreaker.BREAK_STRATEGY_BALANCED);
        if (Build.VERSION.SDK_INT >= 28) v.setAccessibilityHeading(true);
    }
    static TextView heading(LinearLayout parent, int label) { return heading(parent, label, 26, 8, 4); }
    /** One large title per page. */
    static TextView title(LinearLayout parent, int label) { return heading(parent, label, 40, 4, 8); }
    private static TextView heading(LinearLayout parent, int label, int size, int above, int below) {
        Context c = parent.getContext();
        TextView v = new TextView(c);
        v.setText(label); v.setTextSize(size); v.setIncludeFontPadding(false);
        v.setTextColor(c.getColor(R.color.pepouz_onsurface));
        v.setPadding(0, dp(c, above), 0, dp(c, below)); heading(v); fit(v, size, column(c));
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
        t.setText(label); t.setTextSize(sizeSp); t.setTypeface(font(c, false)); t.setTextColor(c.getColor(R.color.pepouz_onsurface));
        t.setBreakStrategy(android.graphics.text.LineBreaker.BREAK_STRATEGY_BALANCED);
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
        int fg = destructive ? R.color.pepouz_error : primary ? R.color.pepouz_onprimary : R.color.pepouz_onsurface;
        // Visage: a row leads somewhere (chevron, no frame); a tonal pill acts immediately.
        boolean row = style == ButtonStyle.SECONDARY && icon != 0;
        int bg = primary ? R.color.pepouz_primary : row || destructive ? R.color.pepouz_surface : R.color.pepouz_primarycontainer;
        int radius = BUTTON_RADIUS_DP;
        b.setBreakStrategy(android.graphics.text.LineBreaker.BREAK_STRATEGY_BALANCED);
        b.setText(label); b.setTextSize(row ? 20 : 18); b.setAllCaps(false);
        b.setTypeface(font(c, !row)); b.setLetterSpacing(0f);
        b.setSingleLine(false); b.setMaxLines(Integer.MAX_VALUE); b.setMinHeight(dp(c, BUTTON_MIN_HEIGHT_DP)); b.setMinimumHeight(dp(c, BUTTON_MIN_HEIGHT_DP));
        fit(b, row ? 20 : 18, column(c) - dp(c, row ? 28 : 40));
        b.setGravity(Gravity.CENTER_VERTICAL | (row ? Gravity.START : Gravity.CENTER_HORIZONTAL));
        if (primary) { b.setMinHeight(dp(c, PRIMARY_MIN_HEIGHT_DP)); b.setMinimumHeight(dp(c, PRIMARY_MIN_HEIGHT_DP)); }
        b.setTextColor(new ColorStateList(new int[][]{new int[]{-android.R.attr.state_enabled},new int[]{}},
                new int[]{c.getColor(R.color.pepouz_onsurfacevariant), c.getColor(fg)}));
        b.setBackgroundTintList(null); b.setStateListAnimator(null);
        StateListDrawable states = new StateListDrawable();
        GradientDrawable disabled = shape(c, R.color.pepouz_background, radius);
        disabled.setStroke(dp(c, 1), c.getColor(R.color.pepouz_onsurfacevariant));
        states.addState(new int[]{-android.R.attr.state_enabled}, disabled);
        GradientDrawable focused = shape(c, bg, radius);
        focused.setStroke(dp(c, 3), c.getColor(fg));
        // A row has no side margin: a frame would run through its words. A thick line under it says the same.
        android.graphics.drawable.LayerDrawable underline = new android.graphics.drawable.LayerDrawable(new android.graphics.drawable.Drawable[]{
                shape(c, R.color.pepouz_primarycontainer, 0), shape(c, fg, 0)});
        underline.setLayerGravity(1, Gravity.BOTTOM); underline.setLayerHeight(1, dp(c, 3));
        states.addState(new int[]{android.R.attr.state_focused}, row ? underline : focused);
        GradientDrawable normal = shape(c, bg, radius);
        if (destructive) normal.setStroke(dp(c, 1), c.getColor(R.color.pepouz_error));
        states.addState(new int[]{}, normal);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf((c.getColor(fg) & 0x00ffffff) | 0x20000000), states, null));
        b.setPadding(row ? 0 : dp(c, 20), dp(c, 12), row ? 0 : dp(c, 20), dp(c, 12));
        if (icon != 0) { b.setCompoundDrawablesRelativeWithIntrinsicBounds(row ? 0 : icon, 0, row ? R.drawable.ic_pepouz_chevron : 0, 0); b.setCompoundDrawablePadding(dp(c, 12)); b.setCompoundDrawableTintList(b.getTextColors()); }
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
    /** Second choice of a sheet: words only, same touch target. */
    static void quiet(Button b) {
        Context c = b.getContext(); GradientDrawable mask = shape(c, R.color.pepouz_onsurface, BUTTON_RADIUS_DP);
        StateListDrawable states = new StateListDrawable();
        GradientDrawable focused = new GradientDrawable(); focused.setCornerRadius(dp(c, BUTTON_RADIUS_DP)); focused.setStroke(dp(c, 3), c.getColor(R.color.pepouz_onsurface));
        states.addState(new int[]{android.R.attr.state_focused}, focused);
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(c.getColor(R.color.pepouz_onsurface) & 0xffffff | 0x20000000), states, mask));
        b.setTypeface(font(c, false));
    }
    /** Turns a row into a line with its state on the right and an optional explanation under its name. */
    static void state(Button row, CharSequence name, CharSequence state, int color, CharSequence detail) {
        Context c = row.getContext();
        detail(row, name, detail); row.setContentDescription(name + ", " + state + (detail == null ? "" : ". " + detail));
        TextView mark = text(c, state, 17, Gravity.END); mark.setTypeface(font(c, true)); mark.setTextColor(c.getColor(color));
        boolean stacked = narrow(c);
        mark.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO); mark.setMinWidth(dp(c, 48)); mark.setPadding(stacked ? 0 : dp(c, 12), 0, 0, stacked ? dp(c, 8) : 0);
        LinearLayout parent = (LinearLayout) row.getParent(); int at = parent.indexOfChild(row); parent.removeView(row);
        LinearLayout line = new LinearLayout(c); line.setGravity(stacked ? Gravity.START : Gravity.CENTER_VERTICAL);
        line.setOrientation(stacked ? LinearLayout.VERTICAL : LinearLayout.HORIZONTAL);
        row.setCompoundDrawablesRelative(null, null, null, null);
        line.addView(row, stacked ? new LinearLayout.LayoutParams(-1, -2) : new LinearLayout.LayoutParams(0, -2, 1f)); line.addView(mark, new LinearLayout.LayoutParams(-2, -2));
        parent.addView(line, at, new LinearLayout.LayoutParams(-1, -2));
    }
    /** A smaller explanation under the name of a row. */
    static void detail(Button row, CharSequence name, CharSequence detail) {
        Context c = row.getContext();
        android.text.SpannableStringBuilder words = new android.text.SpannableStringBuilder(name);
        if (detail != null && detail.length() != 0) {
            int from = words.length() + 1; words.append('\n').append(detail);
            words.setSpan(new android.text.style.RelativeSizeSpan(0.8f), from, words.length(), 0);
            words.setSpan(new android.text.style.ForegroundColorSpan(c.getColor(R.color.pepouz_onsurfacevariant)), from, words.length(), 0);
        }
        row.setText(words); row.setContentDescription(detail == null || detail.length() == 0 ? name : name + ". " + detail);
    }
    /** A row that must be found at a glance: tinted, or in full colour when it is ready to act. */
    static void notice(Button row, CharSequence name, CharSequence detail, boolean ready) {
        Context c = row.getContext();
        detail(row, name, detail);
        int ink = c.getColor(ready ? R.color.pepouz_onprimary : R.color.pepouz_onsurface);
        android.text.SpannableStringBuilder words = new android.text.SpannableStringBuilder(row.getText());
        words.setSpan(new android.text.style.StyleSpan(Typeface.BOLD), 0, name.length(), 0);
        if (ready) for (Object old : words.getSpans(0, words.length(), android.text.style.ForegroundColorSpan.class)) words.removeSpan(old);
        row.setText(words); row.setTextColor(ink); row.setCompoundDrawableTintList(ColorStateList.valueOf(ink));
        int radius = 18; StateListDrawable states = new StateListDrawable();
        GradientDrawable focused = shape(c, ready ? R.color.pepouz_primary : R.color.pepouz_primarycontainer, radius); focused.setStroke(dp(c, 3), ready ? c.getColor(R.color.pepouz_onprimary) : ink);
        states.addState(new int[]{android.R.attr.state_focused}, focused);
        states.addState(new int[]{}, shape(c, ready ? R.color.pepouz_primary : R.color.pepouz_primarycontainer, radius));
        row.setBackground(new RippleDrawable(ColorStateList.valueOf(ink & 0x00ffffff | 0x26000000), states, null));
        row.setPadding(dp(c, 12), dp(c, 8), dp(c, 12), dp(c, 8));
    }
    /** Navy track, turquoise thumb. Only the look: the native switch keeps its semantics. */
    static void paint(android.widget.Switch control) {
        Context c = control.getContext(); int navy = c.getColor(R.color.pepouz_primary), off = c.getColor(R.color.pepouz_outline);
        StateListDrawable track = new StateListDrawable();
        track.addState(new int[]{android.R.attr.state_focused, android.R.attr.state_checked}, track(c, navy, c.getColor(R.color.pepouz_onprimary)));
        track.addState(new int[]{android.R.attr.state_focused}, track(c, off, navy));
        track.addState(new int[]{android.R.attr.state_checked}, track(c, navy, 0)); track.addState(new int[]{}, track(c, off, 0));
        StateListDrawable thumb = new StateListDrawable();
        thumb.addState(new int[]{android.R.attr.state_checked}, thumb(c, c.getColor(R.color.pepouz_onprimary))); thumb.addState(new int[]{}, thumb(c, 0xffffffff));
        control.setTrackTintList(null); control.setThumbTintList(null); control.setTrackDrawable(track); control.setThumbDrawable(thumb);
        control.setShowText(false); control.setSwitchMinWidth(dp(c, 60)); control.setThumbTextPadding(0); control.setSwitchPadding(0);
    }
    private static GradientDrawable track(Context c, int color, int focus) {
        GradientDrawable d = new GradientDrawable(); d.setColor(color); d.setCornerRadius(dp(c, 18)); d.setSize(dp(c, 60), dp(c, 36));
        if (focus != 0) d.setStroke(dp(c, 3), focus);
        return d;
    }
    private static GradientDrawable thumb(Context c, int color) {
        // The transparent stroke keeps a 4 dp margin inside the track without adding padding to the switch.
        GradientDrawable d = new GradientDrawable(); d.setShape(GradientDrawable.OVAL); d.setColor(color);
        d.setSize(dp(c, 36), dp(c, 36)); d.setStroke(dp(c, 8), 0);
        return d;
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
                    () -> setExpanded(!expanded), icon == 0 ? R.drawable.ic_pepouz_expand : icon, false);
            body = card(parent, R.color.pepouz_surface);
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
            control.setCompoundDrawablesRelativeWithIntrinsicBounds(0, 0, value ? R.drawable.ic_pepouz_collapse : R.drawable.ic_pepouz_expand, 0);
            control.setContentDescription(c.getString(value ? R.string.ui_collapse : R.string.ui_expand, c.getString(title)));
        }
    }

}
