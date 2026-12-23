package fr.bloquepub.app;

import java.time.LocalDate;
import java.time.format.DateTimeFormatter;

/** One line for the "Mises à jour" row. Says only what was observed: an old or failed check never reads "up to date". */
final class UpdateText {
    private UpdateText(){}
    static final String SEARCHING="Vérification en cours…",LATEST="Vous avez la dernière version.",NOTHING="Aucune version publiée pour l’instant.",
            FOUND="Nouvelle version trouvée. Elle arrivera en Wi-Fi.",FAILED="Mise à jour indisponible pour l’instant.",READY="Nouvelle version prête.",DONE="Tout est à jour.",RETRY="Pépouz’ réessaiera tout seul.";
    /** @param checked day of the last completed search, or null when there was none. */
    static String line(boolean ready,String refresh,String outcome,LocalDate checked,LocalDate today){
        if(ready)return "Nouvelle version prête. Touchez pour l’installer.";
        if(SEARCHING.equals(refresh))return "Recherche…";
        if(FOUND.equals(outcome)||NOTHING.equals(outcome))return outcome;
        if(LATEST.equals(outcome))return "À jour, vérifié "+day(checked,today);
        return outcome==null||outcome.isEmpty()?"Touchez pour lancer la recherche.":"La recherche a échoué. Touchez pour réessayer.";
    }
    private static String day(LocalDate checked,LocalDate today){
        if(checked==null||checked.isAfter(today))return "récemment";
        if(checked.equals(today))return "aujourd’hui";
        if(checked.equals(today.minusDays(1)))return "hier";
        String date=DateTimeFormatter.ofPattern(checked.getYear()==today.getYear()?"d MMMM":"d MMMM yyyy",java.util.Locale.FRENCH).format(checked);
        return "le "+(checked.getDayOfMonth()==1?"1er"+date.substring(1):date);
    }
}
