package org.threatintercept.guard;
import java.io.*;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;

/** Readable shared storage only; Android private app/system paths and links are never traversed. */
final class LiveCoverage {
 static boolean allowed(Path base,Path candidate){
  Path p=candidate.toAbsolutePath().normalize();
  if(!p.startsWith(base))return false;
  Path rel=base.relativize(p);
  if(rel.getNameCount()>=2&&rel.getName(0).toString().equalsIgnoreCase("Android")){
   String second=rel.getName(1).toString();
   if(second.equalsIgnoreCase("data")||second.equalsIgnoreCase("obb"))return false;
  }
  return true;
 }
 static Path mutationScope(Path base,Path candidate){
  if(!allowed(base,candidate)||candidate.equals(base))return null;
  Path rel=base.relativize(candidate);
  if(rel.getNameCount()<2)return null;
  String first=rel.getName(0).toString().toLowerCase(Locale.ROOT);
  if(!Arrays.asList("download","downloads","documents","pictures","dcim","movies","music","recordings").contains(first))return null;
  Path scope=base.resolve(rel.getName(0));
  try{if(Files.isSymbolicLink(scope)||!scope.toRealPath().equals(scope)||!Files.isDirectory(scope,LinkOption.NOFOLLOW_LINKS))return null;}catch(IOException e){return null;}
  return scope;
 }
 /** A resumable DFS cursor visits all accessible directories over time without
  * building a whole-volume path list or repeatedly starting at the first directory. */
 static final class Cursor implements AutoCloseable {
  final Deque<Path> roots;
  final Deque<Dir> stack=new ArrayDeque<>();
  int skipped;
  Cursor(Collection<Path> roots){this.roots=new ArrayDeque<>(new LinkedHashSet<>(roots));}
  static final class Dir{final Path root,path;final DirectoryStream<Path> stream;final Iterator<Path> entries;Dir(Path r,Path p)throws IOException{root=r;path=p;stream=Files.newDirectoryStream(p);entries=stream.iterator();}}
  Path rootFor(Path p){for(Dir d:stack)if(p.startsWith(d.root))return d.root;return null;}
  void pop(){Dir d=stack.pop();try{d.stream.close();}catch(IOException ignored){}}
  Path next(){
   while(true){
    if(stack.isEmpty()){if(roots.isEmpty())return null;Path r=roots.removeFirst();try{if(!Files.isDirectory(r,LinkOption.NOFOLLOW_LINKS)||!r.toRealPath().equals(r)){skipped++;continue;}stack.push(new Dir(r,r));return r;}catch(IOException|SecurityException e){skipped++;continue;}}
    Dir d=stack.peek();
    try{
     if(!d.entries.hasNext()){pop();continue;}
     Path p=d.entries.next();
     if(!allowed(d.root,p)||Files.isSymbolicLink(p)){skipped++;continue;}
     BasicFileAttributes a=Files.readAttributes(p,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
     if(a.isDirectory()){if(stack.size()>=64||!p.toRealPath().equals(p)){skipped++;continue;}try{stack.push(new Dir(d.root,p));}catch(IOException|SecurityException e){skipped++;continue;}return p;}
     if(a.isRegularFile())return p;
     skipped++;
    }catch(DirectoryIteratorException e){skipped++;pop();}catch(IOException|SecurityException e){skipped++;}
   }
  }
  public void close(){while(!stack.isEmpty())pop();roots.clear();}
 }
}
