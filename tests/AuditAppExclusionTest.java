package fr.pepouz.app;
import java.util.*;
public final class AuditAppExclusionTest {
    static int n;
    static void ok(boolean b){n++;if(!b)throw new AssertionError("case "+n);}
    public static void main(String[] args){
        String own="fr.pepouz.app";
        Map<String,String> visible=new HashMap<>();visible.put("com.test.a","Same");visible.put("com.test.b","same");visible.put(own,"Pépouz’");
        Set<String> previous=new HashSet<>(Arrays.asList("com.test.a","com.hidden",own));
        AppExclusionList choices=AppExclusionList.build(visible,previous,own,"non visible");
        ok(choices.packages.length==3);ok(choices.labels.length==3);
        ok(Arrays.asList(choices.packages).contains("com.hidden"));
        ok(!Arrays.asList(choices.packages).contains(own));
        int hidden=Arrays.asList(choices.packages).indexOf("com.hidden");
        ok(choices.labels[hidden].equals("com.hidden — non visible"));
        ok(choices.selected.contains("com.hidden"));ok(choices.selected.contains("com.test.a"));
        ok(!choices.selected.contains("com.test.b"));ok(!choices.selected.contains(own));
        int a=Arrays.asList(choices.packages).indexOf("com.test.a"),b=Arrays.asList(choices.packages).indexOf("com.test.b");
        ok(a<b);ok(choices.labels[a].equals("Same (com.test.a)"));
        ok(choices.labels[b].equals("same (com.test.b)"));
        choices.selected.remove("com.hidden");ok(previous.contains("com.hidden"));ok(!choices.selected.contains("com.hidden"));
        AppExclusionList none=AppExclusionList.build(Collections.emptyMap(),Collections.emptySet(),own,"non visible");ok(none.packages.length==0);ok(none.selected.isEmpty());
        System.out.println("Audit app exclusions: "+n+" assertions OK");
    }
}
