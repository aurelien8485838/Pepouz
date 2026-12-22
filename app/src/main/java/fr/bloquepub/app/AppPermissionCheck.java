package fr.bloquepub.app;

import java.util.LinkedHashSet;
import java.util.Set;

/** Observations only: permission grants do not establish use or malicious intent. */
final class AppPermissionCheck {
    private static final String[] NAMES = {"CAMERA", "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_CONTACTS", "READ_SMS", "READ_CALL_LOG", "RECEIVE_SMS", "SEND_SMS", "CALL_PHONE", "WRITE_CONTACTS", "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "WRITE_CALL_LOG", "ANSWER_PHONE_CALLS", "BODY_SENSORS", "BODY_SENSORS_BACKGROUND", "ACTIVITY_RECOGNITION", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE"};
    private static final String[] LABELS = {"Caméra", "Microphone", "Localisation précise", "Localisation approximative", "Localisation en arrière-plan", "Contacts", "Lecture des SMS", "Lecture du journal d’appels", "Réception des SMS", "Envoi de SMS", "Passage d’appels", "Modification des contacts", "État du téléphone", "Numéros de téléphone", "Modification du journal d’appels", "Réponse aux appels", "Capteurs corporels", "Capteurs corporels en arrière-plan", "Activité physique", "Images", "Vidéos", "Audio", "Lecture du stockage partagé", "Écriture du stockage partagé"};
    static final class Observation {
        final boolean known;
        final int granted, notGranted;
        final String detail, grantedNames;
        private Observation(boolean known, int granted, int notGranted, String detail) { this(known, granted, notGranted, detail, ""); }
        private Observation(boolean known, int granted, int notGranted, String detail, String grantedNames) {
            this.grantedNames = grantedNames; this.known = known; this.granted = granted; this.notGranted = notGranted; this.detail = detail;
        }
    }
    // Special access is not a runtime permission grant. Never infer its effective
    // activation from requestedPermissionsFlags (AppOps and user settings differ).
    private static final String[] SPECIAL_NAMES = {"SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
            "PACKAGE_USAGE_STATS", "MANAGE_EXTERNAL_STORAGE", "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"};
    private static final String[] SPECIAL_LABELS = {"Superposition d’écran", "Installation d’APK",
            "Accès aux données d’utilisation", "Accès étendu aux fichiers", "Exemption d’optimisation de batterie"};
    static String specialDeclarations(String[] names) {
        String declared = specialNames(names);
        return declared.isEmpty() ? "" : "\nAccès spéciaux déclarés (activation non vérifiée) : "+declared
                + ". Vérifiez les paramètres Android si nécessaire.";
    }
    /** Declared special access only; its effective activation is not known here. */
    static String specialNames(String[] names) {
        if (names == null) return "";
        Set<String> declared = new LinkedHashSet<>();
        for (int i=0;i<SPECIAL_NAMES.length;i++)
            for (String name:names)
                if (("android.permission."+SPECIAL_NAMES[i]).equals(name)) declared.add(SPECIAL_LABELS[i]);
        return String.join(", ",declared);
    }
    /** Display-only grouping, not a risk score or malware verdict. */
    static int reviewGroup(Observation observation, String special) {
        if (observation == null || !observation.known) return 1;
        return observation.granted > 0 || (special != null && !special.isEmpty()) ? 0 : 2;
    }
    static String safeLabel(CharSequence label, String fallback) {
        if (label == null) return fallback;
        StringBuilder out = new StringBuilder();
        label.codePoints().limit(120).forEach(cp -> {
            int type = Character.getType(cp);
            if (type != Character.CONTROL && type != Character.FORMAT
                    && type != Character.LINE_SEPARATOR && type != Character.PARAGRAPH_SEPARATOR)
                out.appendCodePoint(cp);
        });
        String text = out.toString().trim();
        return text.isEmpty() ? fallback : text;
    }
    static Observation unknown() { return new Observation(false, 0, 0, "Permissions non vérifiables."); }
    private static Observation empty() { return new Observation(true, 0, 0, "Aucune permission ciblée déclarée."); }
    static String describe(String[] names, int[] flags, int grantedMask) { return inspect(names, flags, grantedMask).detail; }
    static Observation inspect(String[] names, int[] flags, int grantedMask) {
        if (names == null && (flags == null || flags.length == 0)) return empty();
        if (names == null || flags == null || names.length != flags.length || grantedMask == 0) return unknown();
        Set<String> granted = new LinkedHashSet<>(), notGranted = new LinkedHashSet<>();
        for (int i = 0; i < NAMES.length; i++) {
            boolean yes = false, no = false;
            for (int j = 0; j < names.length; j++) if (("android.permission." + NAMES[i]).equals(names[j])) {
                if ((flags[j] & grantedMask) != 0) yes = true; else no = true;
            }
            if (yes && no) return unknown();
            if (yes) granted.add(LABELS[i]); else if (no) notGranted.add(LABELS[i]);
        }
        if (granted.isEmpty() && notGranted.isEmpty()) return empty();
        return new Observation(true, granted.size(), notGranted.size(), "Accordées selon Android : " + (granted.isEmpty() ? "aucune ciblée" : String.join(", ", granted))
                + "\nDemandées mais non accordées : " + (notGranted.isEmpty() ? "aucune ciblée" : String.join(", ", notGranted)), String.join(", ", granted));
    }
    /** Counts only; no package identifiers or permission-level details retained. */
    static final class Summary {
        private int total, unknown, withGrants, granted, notGranted;
        void add(Observation observation) {
            total++;
            if (observation == null || !observation.known) { unknown++; return; }
            if (observation.granted > 0) withGrants++;
            granted += observation.granted; notGranted += observation.notGranted;
        }
        String report(boolean partial) {
            return "Pépouz' — bilan agrégé des permissions (format 1)\n" + describe(partial) + "\n";
        }
        String describe(boolean partial) {
            return "Périmètre : applications visibles via le lanceur uniquement, inventaire non exhaustif. "
                    + (partial ? "Collecte partielle. " : "") + "\nApplications observées : " + total
                    + "\nApplications aux permissions non vérifiables : " + unknown
                    + "\nApplications avec au moins une permission ciblée accordée : " + withGrants
                    + "\nAutorisations ciblées accordées (total) : " + granted
                    + "\nAutorisations ciblées demandées mais non accordées (total) : " + notGranted
                    + "\nCes observations ne prouvent ni utilisation ni infection.";
        }
    }
}
