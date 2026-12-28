package org.threatintercept.guard;
import java.util.*;
public final class IndicatorLookupTest{
 public static void main(String[] args){
  String hash=String.join("",Collections.nCopies(64,"a"));
  if(!IndicatorLookup.canonical(" "+hash.toUpperCase(Locale.ROOT)+" ").equals(hash))throw new AssertionError("normalization");
  try{IndicatorLookup.canonical("https://example.invalid");throw new AssertionError("URL accepted");}catch(IllegalArgumentException expected){}
  Map<String,String> sources=new LinkedHashMap<>();sources.put("Research fixture","Known report · retrieved yesterday");
  String found=IndicatorLookup.report(hash,sources,"false positive",true);
  if(!found.contains("Research fixture")||!found.contains("Retrieved".toLowerCase(Locale.ROOT))||!found.contains("not confirmed")||!found.contains("advisory only")||!found.contains("not independently authenticated"))throw new AssertionError(found);
  if(!IndicatorLookup.report(ScanEngine.EICAR_SHA256,sources,null,false).contains("Harmless antivirus test"))throw new AssertionError("EICAR");
  if(!IndicatorLookup.report(hash,Collections.emptyMap(),null,false).contains("No match does not establish safety"))throw new AssertionError("negative");
  System.out.println("PASS: exact digest evidence and review-only report");
 }
}
