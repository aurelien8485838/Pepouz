package fr.bloquepub.app;

import java.util.*;

/** Local, user-requested selection. Never infer that a package absent from the query is malicious. */
final class AppExclusionList {
    final String[] labels, packages;
    final Set<String> selected;
    private AppExclusionList(String[] labels,String[] packages,Set<String> selected){
        this.labels=labels;this.packages=packages;this.selected=selected;
    }
    /** The name alone when it is enough; the package only to tell two identical names apart. */
    String name(int i){
        String suffix=" ("+packages[i]+")";
        if(!labels[i].endsWith(suffix))return labels[i];
        String name=labels[i].substring(0,labels[i].length()-suffix.length());int same=0;
        for(int j=0;j<labels.length;j++)if(labels[j].equals(name+" ("+packages[j]+")"))same++;
        return same>1?labels[i]:name;
    }
    static AppExclusionList build(Map<String,String> visible,Set<String> previouslyExcluded,String own,String notVisible){
        Map<String,String> rows=new HashMap<>();
        Set<String> selected=new HashSet<>(previouslyExcluded);
        selected.remove(own);
        for(Map.Entry<String,String> entry:visible.entrySet()){
            String pkg=entry.getKey();if(!own.equals(pkg))rows.put(pkg,entry.getValue()+" ("+pkg+")");
        }
        // Missing from the launcher query does not mean uninstalled. Keep its saved exclusion editable.
        for(String pkg:selected)rows.putIfAbsent(pkg,pkg+" — "+notVisible);
        List<String> ordered=new ArrayList<>(rows.keySet());
        ordered.sort(Comparator.comparing((String pkg)->rows.get(pkg),String.CASE_INSENSITIVE_ORDER).thenComparing(Comparator.naturalOrder()));
        String[] packages=ordered.toArray(new String[0]),labels=new String[packages.length];
        for(int i=0;i<packages.length;i++)labels[i]=rows.get(packages[i]);
        return new AppExclusionList(labels,packages,selected);
    }
}
