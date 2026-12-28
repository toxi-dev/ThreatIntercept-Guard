package org.threatintercept.guard;
import java.util.*;
/** Exact local evidence lookup. Report text never authorizes remediation. */
final class IndicatorLookup {
 static String canonical(String text){
  String hash=text==null?"":text.trim().toLowerCase(Locale.ROOT);
  if(!hash.matches("[a-f0-9]{64}"))throw new IllegalArgumentException("Enter exactly 64 hexadecimal SHA-256 characters.");
  return hash;
 }
 static String report(String hash,Map<String,String> sources,String local,boolean imported){
  if(hash.equals(ScanEngine.EICAR_SHA256))return "Harmless antivirus test\nEICAR is deliberately non-malicious. No remediation is appropriate.";
  StringBuilder out=new StringBuilder().append(sources.size()).append(" matching local sources");
  for(Map.Entry<String,String> e:sources.entrySet())out.append("\n\n").append(e.getKey()).append("\n").append(e.getValue());
  if(local!=null)out.append("\n\nYour review: ").append(local).append(" · advisory only");
  if(imported)out.append("\n\nImported malicious review claim · not independently authenticated");
  return out.append("\n\nMatches are evidence for review, not confirmed engine detections. No match does not establish safety. No hash or file is sent anywhere.").toString();
 }
}
