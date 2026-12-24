package fr.pepouz.app;

/** Deterministic local text report, with explicit non-comparability reasons. */
final class AuditComparisonText {
    private AuditComparisonText(){}
    static String render(AuditComparison.Campaign a, AuditComparison.Campaign b){
        StringBuilder text=new StringBuilder("COMPARAISON DES CAMPAGNES v1\nConditions similaires déclarées par l’utilisateur, non vérifiées physiquement.\n");
        for(AuditComparison.Row r:AuditComparison.compare(a,b)){
            text.append(r.id).append(" : ").append(r.before==null?"N/A":r.before).append(" → ").append(r.after==null?"N/A":r.after).append(" | ").append(r.change).append(" (" ).append(r.reason).append(")\n");
        }
        text.append("Mesures ponctuelles — aucun verdict de performance\n");
        for(AuditMetrics.Row r:AuditMetrics.compare(a,b,true)){
            text.append(r.id).append(" [").append(r.unit).append("] : ").append(r.before==null?"N/A":r.before).append(" → ").append(r.after==null?"N/A":r.after).append(" | delta=").append(r.delta==null?"N/A":r.delta).append(" (").append(r.reason).append(")\n");
        }
        return text.toString();
    }
}
