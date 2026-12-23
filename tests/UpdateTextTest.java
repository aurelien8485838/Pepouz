package fr.bloquepub.app;

import java.time.LocalDate;

public final class UpdateTextTest {
    private static int checks;
    private static void same(String wanted,boolean ready,String refresh,String outcome,LocalDate checked){
        checks++;String actual=UpdateText.line(ready,refresh,outcome,checked,LocalDate.of(2027,1,5));
        if(!wanted.equals(actual))throw new AssertionError(actual);
    }
    public static void main(String[] args){
        LocalDate today=LocalDate.of(2027,1,5);
        same("Nouvelle version prête. Touchez pour l’installer.",true,UpdateText.SEARCHING,UpdateText.LATEST,today);
        same("Recherche…",false,UpdateText.SEARCHING,UpdateText.LATEST,today);
        same("À jour, vérifié aujourd’hui",false,"",UpdateText.LATEST,today);
        same("À jour, vérifié hier",false,"",UpdateText.LATEST,today.minusDays(1));
        same("À jour, vérifié le 1er janvier",false,"",UpdateText.LATEST,LocalDate.of(2027,1,1));
        same("À jour, vérifié le 11 décembre 2026",false,"",UpdateText.LATEST,LocalDate.of(2026,12,11));
        same("À jour, vérifié récemment",false,"",UpdateText.LATEST,null);
        same("À jour, vérifié récemment",false,"",UpdateText.LATEST,today.plusDays(3));
        same("Aucune version publiée pour l’instant.",false,"",UpdateText.NOTHING,today);
        same(UpdateText.FOUND,false,"",UpdateText.FOUND,today);
        same("La recherche a échoué. Touchez pour réessayer.",false,"",UpdateText.FAILED,today);
        same("Touchez pour lancer la recherche.",false,"","",null);same("Touchez pour lancer la recherche.",false,null,null,null);
        System.out.println("UpdateText: "+checks+" checks OK");
    }
}
