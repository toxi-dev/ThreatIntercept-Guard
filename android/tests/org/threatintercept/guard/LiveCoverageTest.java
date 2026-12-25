package org.threatintercept.guard;
import java.nio.file.*;import java.util.*;
public final class LiveCoverageTest {
 public static void main(String[] args)throws Exception{
  Path t=Files.createTempDirectory("guard-live-qa").toRealPath();
  try{
   Path docs=Files.createDirectories(t.resolve("Documents"));Path film=Files.createDirectories(t.resolve("Movies"));
   Path privateDir=Files.createDirectories(t.resolve("Android/data/com.example"));Path obb=Files.createDirectories(t.resolve("Android/obb"));Path media=Files.createDirectories(t.resolve("Android/media"));
   Path a=Files.write(docs.resolve("a.txt"),new byte[]{1}),b=Files.write(film.resolve("b.txt"),new byte[]{2}),c=Files.write(privateDir.resolve("secret.txt"),new byte[]{3}),d=Files.write(obb.resolve("secret.txt"),new byte[]{4}),e=Files.write(media.resolve("c.txt"),new byte[]{5}),f=Files.write(t.resolve("root.txt"),new byte[]{6});
   if(!LiveCoverage.allowed(t,a)||LiveCoverage.allowed(t,c)||LiveCoverage.allowed(t,d)||!LiveCoverage.allowed(t,e))throw new AssertionError("incorrect coverage");
   if(!docs.equals(LiveCoverage.mutationScope(t,a))||LiveCoverage.mutationScope(t,e)!=null||LiveCoverage.mutationScope(t,f)!=null)throw new AssertionError("unsafe remediation");
   try{Files.createSymbolicLink(docs.resolve("link"),privateDir);}catch(UnsupportedOperationException|java.io.IOException ignored){}
   Set<Path> seen=new HashSet<>();try(LiveCoverage.Cursor cursor=new LiveCoverage.Cursor(Arrays.asList(t,t))){Path p;while((p=cursor.next())!=null)seen.add(p);}
   if(!seen.containsAll(Arrays.asList(a,b,e,f))||seen.contains(c)||seen.contains(d)||seen.contains(docs.resolve("link")))throw new AssertionError("traversal coverage");
   System.out.println("PASS: whole shared volume traversal, Android private storage excluded, safe mutation scope only");
  }finally{try(java.util.stream.Stream<Path> paths=Files.walk(t)){for(Path p:paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(p);}}
 }
}
