package fr.pepouz.app;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.PersistableBundle;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.EditText;

/** Best-effort UI privacy hints, not encryption or a keyboard sandbox. */
final class PrivacyUi {
    private PrivacyUi() {}
    static void privateInput(EditText field) {
        field.setSaveEnabled(false);
        field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        field.setImeOptions(field.getImeOptions() | EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
    }
    static boolean copySensitive(Context context, String label, String value) {
        ClipboardManager clipboard = context.getSystemService(ClipboardManager.class);
        if (clipboard == null) return false;
        ClipData clip = ClipData.newPlainText(label, value);
        PersistableBundle flags = new PersistableBundle();
        flags.putBoolean("android.content.extra.IS_SENSITIVE", true);
        clip.getDescription().setExtras(flags);
        clipboard.setPrimaryClip(clip);
        return true;
    }
}
