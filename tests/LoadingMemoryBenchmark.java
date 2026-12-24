package fr.pepouz.app;
import java.io.*;
import java.util.*;
/** Standalone comparison; compile against either 1.5.1 or 1.5.2 sources via scripts/benchmark-loading.sh. */
public final class LoadingMemoryBenchmark {
    static volatile Object retained;
    public static void main(String[] args)throws Exception {
        File input=new File(args[0]);long start=System.nanoTime();
        // Both paths retain the previous snapshot while preparing the replacement.
        retained=new FilterIndex(Set.of("old.example.net"),Set.of());
        FilterIndex index=LoadingPath.build(input);
        if(index.denyCount()!=198577||index.allowCount()!=11||!index.blocked("tracker100000.example.net")||index.blocked("safe.tracker0.example.net"))throw new AssertionError("benchmark index");
        retained=index;
        System.out.printf(Locale.ROOT,"rules=%d payload=%d bytes build=%.2f ms%n",index.denyCount(),index.payloadBytes(),(System.nanoTime()-start)/1e6);
    }
}
