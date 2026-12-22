package fr.bloquepub.app;

import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.function.Supplier;

/** Voluntary local observations, not an infection scan or a security certification. */
final class DeviceSecurityCheck {
    enum State { OBSERVED, REVIEW, UNKNOWN }
    static final class Finding {
        final State state; final String detail;
        Finding(State state, String detail) { this.state = state; this.detail = detail; }
    }
    static <T> T observe(Supplier<T> source) {
        try { return source.get(); } catch (RuntimeException e) { return null; }
    }
    static Finding lock(Boolean secure) {
        if (secure == null) return new Finding(State.UNKNOWN, "Verrouillage : non vérifiable.");
        return secure ? new Finding(State.OBSERVED, "Verrouillage de l’écran : OK")
                : new Finding(State.REVIEW, "Ajoutez un code ou un mot de passe à votre téléphone.");
    }
    static Finding patch(String date, LocalDate today) {
        if (date == null || today == null || !date.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}")) return unknownPatch();
        LocalDate patch = observe(() -> LocalDate.parse(date));
        if (patch == null || patch.getYear() < 2015 || patch.isAfter(today)) return unknownPatch();
        long age = ChronoUnit.DAYS.between(patch, today);
        return new Finding(age > 90 ? State.REVIEW : State.OBSERVED,
                age > 90 ? "Dernière mise à jour de sécurité : " + patch.format(java.time.format.DateTimeFormatter.ofPattern("dd/MM/yyyy")) + ". Cherchez-en une plus récente."
                        : "Mises à jour Android : OK");
    }
    // Android DevicePolicyManager.ENCRYPTION_STATUS_* public values.
    static Finding encryption(Integer status) {
        if (status == null) return new Finding(State.UNKNOWN, "Chiffrement : non vérifiable.");
        switch (status) {
            case 0: return new Finding(State.REVIEW, "Vérifiez le chiffrement dans les réglages Android.");
            case 1: return new Finding(State.REVIEW, "Vérifiez le chiffrement dans les réglages Android.");
            case 2: return new Finding(State.REVIEW, "Vérifiez le chiffrement dans les réglages Android.");
            case 3: return new Finding(State.OBSERVED, "Chiffrement : OK");
            case 4: return new Finding(State.REVIEW, "Chiffrement actif. Ajoutez un code pour mieux le protéger.");
            case 5: return new Finding(State.OBSERVED, "Chiffrement : OK");
            default: return new Finding(State.UNKNOWN, "Chiffrement : non vérifiable.");
        }
    }
    static Finding administrators(Boolean present) {
        if (present == null) return new Finding(State.UNKNOWN, "Administrateurs : non vérifiables.");
        return present ? new Finding(State.REVIEW, "Une application a des droits d’administrateur. C’est normal sur un téléphone professionnel. Sinon, vérifiez-la.")
                : new Finding(State.OBSERVED, "Administrateurs : OK");
    }
    static Finding accessibility(Integer enabled) {
        if (enabled == null || enabled < 0)
            return new Finding(State.UNKNOWN, "Accessibilité : non vérifiable.");
        if (enabled == 0)
            return new Finding(State.OBSERVED, "Accessibilité : OK");
        return new Finding(State.REVIEW, (enabled == 1 ? "1 service d’accessibilité actif. Vérifiez que vous le connaissez. Ne le coupez pas s’il vous aide."
                : enabled + " services d’accessibilité actifs. Vérifiez que vous les connaissez. Ne les coupez pas s’ils vous aident."));
    }
    static Finding usbDebugging(Integer setting) {
        if (setting == null || (setting != 0 && setting != 1))
            return new Finding(State.UNKNOWN, "Débogage USB : non vérifiable.");
        return setting == 1
                ? new Finding(State.REVIEW, "Le débogage USB est actif. Coupez-le si vous ne vous en servez pas.")
                : new Finding(State.OBSERVED, "Débogage USB : OK");
    }
    private static Finding unknownPatch() { return new Finding(State.UNKNOWN, "Vérifiez les mises à jour dans Android."); }
}
