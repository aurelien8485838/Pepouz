package fr.pepouz.app;
import java.util.*;
/** Standalone approximate retained Java heap benchmark; run in separate JVMs. */
public final class IndexMemoryBenchmark {
 static volatile Object retained;
 static long heap() throws InterruptedException {for(int i=0;i<4;i++){System.gc();Thread.sleep(100);}Runtime r=Runtime.getRuntime();return r.totalMemory()-r.freeMemory();}
 static Object build(boolean packed){Set<String>d=new HashSet<>(),a=new HashSet<>();for(int i=0;i<198577;i++)d.add("tracker"+i+".example.net");for(int i=0;i<11;i++)a.add("safe.tracker"+i+".example.net");if(packed)return new FilterIndex(d,a);return List.of(Collections.unmodifiableSet(new HashSet<>(d)),Collections.unmodifiableSet(new HashSet<>(a)));}
 public static void main(String[] args)throws Exception{boolean packed=args[0].equals("packed");long before=heap();retained=build(packed);long after=heap();System.out.println(args[0]+" retained heap delta bytes="+(after-before));}
}
