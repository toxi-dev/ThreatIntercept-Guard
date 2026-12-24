package org.threatintercept.guard;
import java.io.*;import java.util.*;import java.security.*;import java.util.concurrent.atomic.AtomicBoolean;
public class EngineTest {
 public static void main(String[] args)throws Exception{
  AtomicBoolean stop=new AtomicBoolean(); byte[] safe="hello".getBytes("UTF-8");
  ScanEngine.Result r=ScanEngine.scan(new ByteArrayInputStream(safe),"safe.txt",Collections.emptyMap(),stop);
  if(!r.sha256.equals("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")||!r.status.equals("NO MATCH")||r.bytes!=5)throw new AssertionError(r.sha256);
  Map<String,String> m=ScanEngine.parseDefinitions(new ByteArrayInputStream((r.sha256+" fixture\n").getBytes("UTF-8")));
  if(!ScanEngine.scan(new ByteArrayInputStream(safe),"fixture",m,stop).status.equals("HASH MATCH"))throw new AssertionError();
  if(!ScanEngine.scan(new ByteArrayInputStream(new byte[]{'M','Z',1,2}),"picture.jpg",m,stop).status.equals("REVIEW"))throw new AssertionError();
  try{ScanEngine.parseDefinitions(new ByteArrayInputStream("invalid".getBytes()));throw new AssertionError();}catch(IOException expected){}
  String eicar="X5O!P%@AP[4\\PZX54(P^)7CC)7}"+ "$EICAR-STANDARD-"+"ANTIVIRUS-TEST-FILE!$H+H*";
  if(!ScanEngine.scan(new ByteArrayInputStream(eicar.getBytes("US-ASCII")),"test.txt",m,stop).status.equals("TEST SIGNATURE"))throw new AssertionError("EICAR");
  if(args.length>0){try(InputStream f=new FileInputStream(args[0])){if(ScanEngine.parseDefinitions(f).size()!=33)throw new AssertionError("Starter count");}}
  stop.set(true);try{ScanEngine.scan(new ByteArrayInputStream(safe),"safe.txt",m,stop);throw new AssertionError();}catch(InterruptedIOException expected){}
  System.out.println("PASS: known SHA256, imported exact indicator, mismatched header, invalid-list rejection, EICAR memory fixture, starter definitions, cancellation");
 }
}
