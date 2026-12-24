package fr.pepouz.app;

/** Experimental lexical signals only. No verdict, I/O, history or mutable state.
 * Not called by the live DNS path pending independent corpus qualification. */
final class DomainHeuristics {
    private DomainHeuristics() {}
    static final int INVALID = -1;
    static final int LONG_LABEL = 1;
    static final int DIGIT_HEAVY = 2;
    static final int MANY_LABELS = 4;
    static final int ACE_LABEL = 8;
    static final int MANY_HYPHENS = 16;
    static final int ALL_SIGNALS = LONG_LABEL | DIGIT_HEAVY | MANY_LABELS | ACE_LABEL | MANY_HYPHENS;

    /** ASCII DNS presentation name (optional final dot). O(length), no allocations.
     * ACE is merely an encoding indicator, not proof of spoofing. */
    static int signals(String name) {
        if (name == null || name.isEmpty() || name.length() > 254) return INVALID;
        int end = name.length();
        if (name.charAt(end - 1) == '.') end--;
        if (end == 0 || end > 253) return INVALID;
        int flags = 0, labels = 0, start = 0, digits = 0, hyphens = 0;
        for (int i = 0; i <= end; i++) {
            if (i == end || name.charAt(i) == '.') {
                int len = i - start;
                if (len == 0 || len > 63 || name.charAt(start) == '-' || name.charAt(i-1) == '-') return INVALID;
                labels++;
                if (len >= 32) flags |= LONG_LABEL;
                if (len >= 12 && digits * 2 >= len) flags |= DIGIT_HEAVY;
                if (hyphens >= 4) flags |= MANY_HYPHENS;
                if (len > 4 && lower(name.charAt(start)) == 'x' && lower(name.charAt(start+1)) == 'n'
                        && name.charAt(start+2) == '-' && name.charAt(start+3) == '-') flags |= ACE_LABEL;
                start = i + 1; digits = 0; hyphens = 0;
            } else {
                char c = lower(name.charAt(i));
                if (c >= '0' && c <= '9') digits++;
                else if (c == '-') hyphens++;
                else if (c < 'a' || c > 'z') return INVALID;
            }
        }
        if (labels >= 6) flags |= MANY_LABELS;
        return flags;
    }

    private static char lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }
}
