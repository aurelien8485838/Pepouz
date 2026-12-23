package fr.bloquepub.app;

/** Blocked advertising per day, for the last seven days only. Seven numbers: no site, no hour, no history beyond.
 * Pure state; the owner supplies the day and guards every call. */
final class DayCounts {
    static final int DAYS=7;
    static final long UNKNOWN=-1;
    // counts[0] is the latest day seen, counts[1] the day before, and so on.
    private final long[] counts=new long[DAYS];
    private long latest,first;
    DayCounts(long today){latest=first=today;}
    /** Unreadable or absent text starts a new week: a wrong number is worse than a missing one. */
    static DayCounts read(String saved,long today){
        DayCounts d=new DayCounts(today);
        try{
            String[] part=saved.split("\\|",-1),value=part[3].split(",",-1);
            if(!"1".equals(part[0])||part.length!=4||value.length!=DAYS)return d;
            long latest=Long.parseLong(part[1]),first=Long.parseLong(part[2]);long[] read=new long[DAYS];
            if(first>latest||latest<0)return d;
            for(int i=0;i<DAYS;i++)if((read[i]=Long.parseLong(value[i]))<0)return d;
            d.latest=latest;d.first=first;System.arraycopy(read,0,d.counts,0,DAYS);
        }catch(RuntimeException absent){/* new week */}
        return d;
    }
    String text(){
        StringBuilder b=new StringBuilder("1|").append(latest).append('|').append(first).append('|');
        for(int i=0;i<DAYS;i++)b.append(i==0?"":",").append(counts[i]);
        return b.toString();
    }
    void record(long today){
        long ahead=today-latest;
        // A clock moved back by a week or more: nothing kept can be trusted any longer.
        if(ahead<=-DAYS){java.util.Arrays.fill(counts,0);latest=first=today;ahead=0;}
        if(ahead>0){
            for(int i=DAYS-1;i>=0;i--)counts[i]=i>=ahead?counts[i-(int)ahead]:0;
            latest=today;ahead=0;
        }
        // One day behind happens when travelling west: count it where it belongs.
        int at=(int)-ahead;if(today<first)first=today;
        if(counts[at]<Long.MAX_VALUE)counts[at]++;
    }
    /** Oldest first, today last. A day before the count began, or no longer kept, is unknown, never zero. */
    long[] week(long today){
        long[] shown=new long[DAYS];
        for(int i=0;i<DAYS;i++){
            long day=today-(DAYS-1-i),at=latest-day;
            shown[i]=day<Math.min(first,today)||at>=DAYS?UNKNOWN:at>=0?counts[(int)at]:0;
        }
        return shown;
    }
}
