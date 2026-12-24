package fr.pepouz.app;
import java.util.*;
import java.lang.management.ManagementFactory;
public final class UnionBench {
 public static void main(String[] args)throws Exception {
  Set<String> base=new HashSet<>(),security=new HashSet<>();
  for(int i=0;i<198577;i++)base.add("d"+i+".example.net");
  for(int i=180000;i<280000;i++)security.add("d"+i+".example.net");
  Set<String> allow=Set.of("safe.d200000.example.net","d200001.example.net");
  var bean=(com.sun.management.ThreadMXBean)ManagementFactory.getThreadMXBean();bean.setThreadAllocatedMemoryEnabled(true);long id=Thread.currentThread().getId();
  for(int i=0;i<8;i++){long a=bean.getThreadAllocatedBytes(id),t=System.nanoTime();FilterIndex f=SecurityDomainFeed.candidate(base,Collections.emptySet(),security,allow);long dt=System.nanoTime()-t,bytes=bean.getThreadAllocatedBytes(id)-a;
   if(f.denyCount()!=298576||!f.blocked("sub.d279999.example.net")||f.blocked("safe.d200000.example.net")||f.blocked("d200001.example.net"))throw new AssertionError();
   System.out.printf("%d bytes=%d ms=%.3f payload=%d%n",i,bytes,dt/1e6,f.payloadBytes());}
 }
}
