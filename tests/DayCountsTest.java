package fr.bloquepub.app;

import java.util.Arrays;

public final class DayCountsTest {
    private static int checks;
    private static void same(long[] actual,long... wanted){checks++;if(!Arrays.equals(actual,wanted))throw new AssertionError(checks+" "+Arrays.toString(actual)+" != "+Arrays.toString(wanted));}
    private static void add(DayCounts d,long day,int n){for(int i=0;i<n;i++)d.record(day);}
    public static void main(String[] args){
        final long U=DayCounts.UNKNOWN;
        DayCounts d=new DayCounts(100);same(d.week(100),U,U,U,U,U,U,0);
        add(d,100,3);same(d.week(100),U,U,U,U,U,U,3);same(d.week(101),U,U,U,U,U,3,0);
        add(d,102,5);same(d.week(102),U,U,U,U,3,0,5);
        // Every state survives being written and read back.
        d=DayCounts.read(d.text(),102);same(d.week(102),U,U,U,U,3,0,5);
        for(long day=103;day<=107;day++)add(d,day,(int)(day-100));same(d.week(107),0,5,3,4,5,6,7);
        same(d.week(106),U,0,5,3,4,5,6);same(d.week(110),4,5,6,7,0,0,0);same(d.week(200),0,0,0,0,0,0,0);
        add(d,200,1);same(d.week(200),0,0,0,0,0,0,1);
        // Travelling west, then home again.
        add(d,199,2);same(d.week(199),U,0,0,0,0,0,2);same(d.week(200),0,0,0,0,0,2,1);
        // A clock set a year ahead by mistake, then corrected.
        add(d,565,1);add(d,201,4);same(d.week(201),U,U,U,U,U,U,4);add(d,202,1);same(d.week(202),U,U,U,U,U,4,1);
        for(String bad:new String[]{null,"","x","1|2|3","2|100|100|0,0,0,0,0,0,0","1|100|101|0,0,0,0,0,0,0","1|100|100|0,0,0,0,0,0","1|100|100|0,0,-1,0,0,0,0","1|100|100|0,0,a,0,0,0,0","1|-5|-9|0,0,0,0,0,0,0"})
            same(DayCounts.read(bad,300).week(300),U,U,U,U,U,U,0);
        // The clock must never place a number outside the week.
        java.util.Random r=new java.util.Random(9);DayCounts any=new DayCounts(1000);long day=1000;
        for(int i=0;i<200000;i++){day=Math.max(0,day+(r.nextInt(20)==0?r.nextInt(40)-20:0));any.record(day);long[] w=any.week(day);checks++;if(w[6]<1)throw new AssertionError("today lost");if(i%997==0)same(DayCounts.read(any.text(),day).week(day),w);}
        System.out.println("DayCounts: "+checks+" checks OK");
    }
}
