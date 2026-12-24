package fr.pepouz.app;
import java.io.*;import java.nio.charset.StandardCharsets;import java.lang.management.ManagementFactory;
public class FeedBench {
 public static void main(String[] args)throws Exception {StringBuilder s=new StringBuilder();for(int i=0;i<100000;i++)s.append("d").append(i).append(".example\n");byte[] b=s.toString().getBytes(StandardCharsets.US_ASCII);var bean=(com.sun.management.ThreadMXBean)ManagementFactory.getThreadMXBean();bean.setThreadAllocatedMemoryEnabled(true);long id=Thread.currentThread().getId();for(int j=0;j<8;j++){long a=bean.getThreadAllocatedBytes(id),t=System.nanoTime();var set=SecurityDomainFeed.read(new ByteArrayInputStream(b));long elapsed=System.nanoTime()-t,alloc=bean.getThreadAllocatedBytes(id)-a;if(set.size()!=100000)throw new AssertionError();System.out.printf("%d bytes=%d ms=%.3f%n",j,alloc,elapsed/1e6);}}
}
