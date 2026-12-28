package org.threatintercept.guard;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
public final class InspectionStampTest {
 public static void main(String[] args)throws Exception{
  Path d=Files.createTempDirectory("guard-stamp"),p=d.resolve("benign.apk");
  try{
   Files.write(p,new byte[]{1,2,3});
   BasicFileAttributes before=InspectionStamp.read(p);
   if(!InspectionStamp.complete(before,InspectionStamp.read(p),3))throw new AssertionError("unchanged refused");
   if(InspectionStamp.complete(before,InspectionStamp.read(p),2))throw new AssertionError("partial stream cached");
   Files.write(p,new byte[]{1,2,3,4});
   if(InspectionStamp.complete(before,InspectionStamp.read(p),3))throw new AssertionError("changed file cached");
   try{InspectionStamp.read(d);throw new AssertionError("directory accepted");}catch(java.io.IOException expected){}
   System.out.println("PASS: stable identity, exact bytes, changed-file rejection");
  }finally{Files.deleteIfExists(p);Files.deleteIfExists(d);}
 }
}
