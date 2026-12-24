package org.threatintercept.guard;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Only positive, explicitly typed sample hashes become exact-match signatures. */
public final class FeedParser {
 public static final String HASH="(?i)[0-9a-f]{64}";
 public static Map<String,String> eset(byte[] raw,String source)throws IOException {
  Map<String,String> result=new LinkedHashMap<>();
  for(String line:new String(raw,StandardCharsets.UTF_8).split("\\r?\\n")){
   line=line.trim();if(line.isEmpty())continue;
   if(!line.matches(HASH))throw new IOException("Invalid ESET sample hash");
   result.put(line.toLowerCase(Locale.ROOT),source);
   if(result.size()>100000)throw new IOException("Definition limit exceeded");
  }
  if(result.isEmpty())throw new IOException("Empty sample list");return result;
 }
 public static Map<String,String> meta(byte[] raw,boolean packages)throws IOException {
  String[] rows=new String(raw,StandardCharsets.UTF_8).split("\\r?\\n");
  if(rows.length==0 || !rows[0].equals("indicator_type\tindicator_value\tcomment\tds"))throw new IOException("Unexpected Meta schema");
  Map<String,String> result=new LinkedHashMap<>();
  for(int i=1;i<rows.length;i++){
   if(rows[i].isEmpty())continue;String[] f=rows[i].split("\t",-1);if(f.length!=4)throw new IOException("Invalid Meta row");
   if(!f[0].equals(packages?"android_package_name":"sha256"))continue;
   if(!(packages?f[1].matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+"):f[1].matches(HASH)))throw new IOException("Invalid typed indicator");
   result.put(packages?f[1]:f[1].toLowerCase(Locale.ROOT),packages?"Meta mobile apps (2022 report)":"Meta malware samples (2023 report)");
  }
  if(result.isEmpty())throw new IOException("No matching typed indicators");return result;
 }
}
