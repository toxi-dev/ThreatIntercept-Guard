package org.threatintercept.guard;

import java.io.*;
import java.nio.channels.Channels;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** Bounded, read-only traversal of already-authorized shared-storage roots. No link following. */
public final class StorageSweep {
 public static final long DEFAULT_BYTES=256L*1024*1024*1024, SINGLE_BYTES=16L*1024*1024*1024;
 public static final int DEFAULT_OBJECTS=200000, DEPTH=64;
 public interface Visitor { void scan(Path file,InputStream in)throws Exception; void skip(String reason); }
 public static final class Totals {public long bytes;public int objects,skipped,roots;public boolean limited;}
 private static boolean protectedDirectory(Path relative){return relative.getNameCount()>=2&&relative.getName(0).toString().equalsIgnoreCase("Android")&&(relative.getName(1).toString().equalsIgnoreCase("data")||relative.getName(1).toString().equalsIgnoreCase("obb"));}
 private static boolean cancelled(AtomicBoolean stop,Totals totals){return stop.get()||totals.limited;}
 private static boolean allow(Totals t,int maxObjects,long maxBytes){if(t.objects>=maxObjects||t.bytes>=maxBytes){t.limited=true;return false;}t.objects++;return true;}
 private static void skip(Totals t,Visitor visitor,String reason){t.skipped++;visitor.skip(reason);}
 public static Totals scan(Collection<Path> roots,AtomicBoolean stop,int maxObjects,long maxBytes,Visitor visitor){
  Totals t=new Totals();Set<Path> visitedRoots=new HashSet<>();
  for(Path candidate:roots){if(cancelled(stop,t))break;try{
   final Path root=candidate.toRealPath();if(!Files.isDirectory(root,LinkOption.NOFOLLOW_LINKS)||!visitedRoots.add(root))continue;t.roots++;
   Files.walkFileTree(root,EnumSet.noneOf(FileVisitOption.class),DEPTH,new SimpleFileVisitor<Path>(){
    public FileVisitResult preVisitDirectory(Path p,BasicFileAttributes a){if(cancelled(stop,t)||!allow(t,maxObjects,maxBytes))return FileVisitResult.TERMINATE;if(!p.equals(root)&&protectedDirectory(root.relativize(p))){skip(t,visitor,"Android excludes "+root.relativize(p));return FileVisitResult.SKIP_SUBTREE;}return FileVisitResult.CONTINUE;}
    public FileVisitResult visitFile(Path p,BasicFileAttributes a){if(cancelled(stop,t)||!allow(t,maxObjects,maxBytes))return FileVisitResult.TERMINATE;
     if(a.isSymbolicLink()||!a.isRegularFile()){skip(t,visitor,"Non-regular file or symbolic link not read: "+p.getFileName());return FileVisitResult.CONTINUE;}
     if(protectedDirectory(root.relativize(p))){skip(t,visitor,"Protected Android storage excluded");return FileVisitResult.CONTINUE;}
     if(a.size()>SINGLE_BYTES||a.size()>maxBytes-t.bytes){skip(t,visitor,"File exceeds scan size budget: "+p.getFileName());return FileVisitResult.CONTINUE;}
     try {if(!p.toRealPath().startsWith(root))throw new IOException("File outside shared root");try(InputStream raw=Channels.newInputStream(Files.newByteChannel(p,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS));InputStream guarded=new FilterInputStream(raw){long fileBytes;
       private void count(int n)throws IOException{if(n>0){t.bytes+=n;fileBytes+=n;if(t.bytes>maxBytes||fileBytes>SINGLE_BYTES){t.limited=true;throw new IOException("Scan byte budget reached");}}}
       @Override public int read(byte[] b,int off,int len)throws IOException{if(stop.get())throw new InterruptedIOException("Cancelled");long allowed=Math.min(maxBytes-t.bytes,SINGLE_BYTES-fileBytes);if(allowed<=0){int extra=super.read();if(extra==-1)return -1;t.limited=true;throw new IOException("Read limit reached");}int n=super.read(b,off,(int)Math.min(len,allowed));count(n);return n;}
       @Override public int read()throws IOException{byte[] one=new byte[1];int n=read(one,0,1);return n<0?-1:one[0]&255;}
      }){visitor.scan(p,guarded);}}
     catch(Exception e){if(!stop.get())skip(t,visitor,"Unable to read "+p.getFileName()+" ("+e.getClass().getSimpleName()+")");}
     return cancelled(stop,t)?FileVisitResult.TERMINATE:FileVisitResult.CONTINUE;}
    public FileVisitResult visitFileFailed(Path p,IOException e){if(cancelled(stop,t)||!allow(t,maxObjects,maxBytes))return FileVisitResult.TERMINATE;skip(t,visitor,"Unavailable: "+p.getFileName());return FileVisitResult.CONTINUE;}
    public FileVisitResult postVisitDirectory(Path p,IOException e){if(e!=null&&!stop.get())skip(t,visitor,"Incomplete folder: "+p.getFileName());return cancelled(stop,t)?FileVisitResult.TERMINATE:FileVisitResult.CONTINUE;}
   });
  }catch(Exception e){if(!stop.get())skip(t,visitor,"Storage volume unavailable: "+candidate.getFileName());}}
  return t;
 }
}
