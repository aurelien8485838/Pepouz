package fr.pepouz.app;
import java.io.*;import java.nio.charset.StandardCharsets;import java.lang.management.ManagementFactory;import java.util.*;
public class Perf {
 public static void main(String[] args)throws Exception {
  StringBuilder s=new StringBuilder();for(int i=0;i<198577;i++)s.append(i%3==0?"||":"").append("tracker").append(i).append(".example.net").append(i%3==0?"^\n":"\n");
  for(int i=0;i<11;i++)s.append("@@||safe.tracker").append(i).append(".example.net^\n");byte[] b=s.toString().getBytes(StandardCharsets.US_ASCII);
  com.sun.management.ThreadMXBean bean=(com.sun.management.ThreadMXBean)ManagementFactory.getThreadMXBean();bean.setThreadAllocatedMemoryEnabled(true);long id=Thread.currentThread().getId();
  for(int i=0;i<9;i++){long a=bean.getThreadAllocatedBytes(id),t=System.nanoTime();FilterIndex f=RuleParser.downloaded(new ByteArrayInputStream(b)).mergeForIndex(new RuleParser.Parsed(new HashSet<>(),new HashSet<>()),"");long ns=System.nanoTime()-t,alloc=bean.getThreadAllocatedBytes(id)-a;if(f.denyCount()!=198577||f.allowCount()!=11||!f.blocked("tracker100000.example.net")||f.blocked("safe.tracker0.example.net"))throw new AssertionError();if(i>=3)System.out.printf(Locale.ROOT,"ms=%.3f allocated=%d payload=%d%n",ns/1e6,alloc,f.payloadBytes());}
 }
}
