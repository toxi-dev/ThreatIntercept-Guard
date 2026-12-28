package org.threatintercept.guard;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.io.IOException;
/** Local identity snapshot; never cache an inspection if identity changed. */
final class InspectionStamp {
 static BasicFileAttributes read(Path p)throws IOException{
  BasicFileAttributes a=Files.readAttributes(p,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
  if(!a.isRegularFile()||a.isSymbolicLink())throw new IOException("Not an ordinary file");
  return a;
 }
 static String key(BasicFileAttributes a){
  return a.size()+":"+a.lastModifiedTime()+":"+a.creationTime()+":"+String.valueOf(a.fileKey());
 }
 static boolean complete(BasicFileAttributes before,BasicFileAttributes after,long bytes){
  return bytes==before.size()&&key(before).equals(key(after));
 }
}
