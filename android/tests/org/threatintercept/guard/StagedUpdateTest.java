package org.threatintercept.guard;
import java.nio.file.*;import java.io.*;import java.security.*;import java.util.concurrent.atomic.AtomicBoolean;
public final class StagedUpdateTest{
 public static void main(String[] args)throws Exception{
  Path dir=Files.createTempDirectory("guard-cache-test");AtomicBoolean stop=new AtomicBoolean();byte[] raw="harmless fixture".getBytes(java.nio.charset.StandardCharsets.UTF_8);StringBuilder h=new StringBuilder();for(byte b:MessageDigest.getInstance("SHA-256").digest(raw))h.append(String.format("%02x",b&255));String hash=h.toString();
  File target=StagedUpdate.file(dir.toFile(),17,hash);File temp=File.createTempFile("fixture",".apk",dir.toFile());
  Files.write(temp.toPath(),raw);StagedUpdate.publish(temp,target);
  if(!StagedUpdate.matches(target,raw.length,hash,stop))throw new AssertionError("verified cache refused");
  Files.write(target.toPath(),new byte[raw.length]);if(StagedUpdate.matches(target,raw.length,hash,stop))throw new AssertionError("tampered cache accepted");
  Files.write(target.toPath(),raw);stop.set(true);try{StagedUpdate.matches(target,raw.length,hash,stop);throw new AssertionError("cancelled cache accepted");}catch(InterruptedIOException expected){}stop.set(false);
  try{StagedUpdate.filename(17,"../wrong");throw new AssertionError("bad path accepted");}catch(IllegalArgumentException expected){}
  File future=StagedUpdate.file(dir.toFile(),18,hash);Files.write(future.toPath(),raw);StagedUpdate.pruneInstalled(dir.toFile(),17);if(target.exists()||!future.exists())throw new AssertionError("prune scope");
  Files.delete(future.toPath());Files.delete(dir);System.out.println("PASS: staged release identity, hash/size, cancellation, atomic publication and obsolete-only cleanup");
 }
}
