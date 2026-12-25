package org.threatintercept.guard;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class WebDomains {
 static final int CAP=8*1024*1024, MAX=200000;
 static final long AGE=7L*86400000L;
 static final String FEED="https://hole.cert.pl/domains/v2/domains.txt", TEST="guard-test.invalid";
 final Set<String> exact=new HashSet<>(),wild=new HashSet<>(),exception=new HashSet<>();
 WebDomains(InputStream stream)throws IOException {
  try(BufferedReader r=new BufferedReader(new InputStreamReader(stream,StandardCharsets.UTF_8))) {
   for(String line;(line=r.readLine())!=null;) {
    if(line.isEmpty()||line.startsWith("//"))continue;
    try{if(line.startsWith("*."))wild.add(normalize(line.substring(2)));else if(line.startsWith("!"))exception.add(normalize(line.substring(1)));else exact.add(normalize(line));}catch(IllegalArgumentException ignored){}
   }
  }
 }
 static String normalize(String s){return IDN.toASCII(s.endsWith(".")?s.substring(0,s.length()-1):s,IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);}
 boolean valid(String host){
  String[] p=host.split("\\.",-1);
  if(p.length<2||host.length()>253||!p[p.length-1].matches("[a-z][a-z0-9-]*"))return false;
  for(String l:p)if(!l.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"))return false;
  if(Arrays.asList("invalid","localhost","local","test","example","onion","arpa").contains(p[p.length-1])||Arrays.asList("example.com","example.org","example.net").contains(host))return false;
  return exception.contains(host)||!(exact.contains(host)||wild.contains(host.substring(host.indexOf('.')+1)));
 }
 Set<String> parse(byte[] raw,int minimum)throws IOException {
  if(raw.length>CAP)throw new IOException("Feed exceeds size limit");
  Set<String> result=new HashSet<>();int total=0,bad=0;
  try(BufferedReader r=new BufferedReader(new InputStreamReader(new ByteArrayInputStream(raw),StandardCharsets.UTF_8))){
   for(String line;(line=r.readLine())!=null;){line=line.trim();if(line.startsWith("\uFEFF"))line=line.substring(1);if(line.isEmpty()||line.startsWith("#"))continue;total++;
    try{String host=normalize(line);if(!valid(host))bad++;else result.add(host);}catch(IllegalArgumentException e){bad++;}
    if(result.size()>MAX)throw new IOException("Feed exceeds domain capacity");
   }
  }
  if(result.size()<minimum||bad>Math.max(3,total*.01))throw new IOException("Invalid or incomplete threat feed");
  return Collections.unmodifiableSet(result);
 }
 static String host(String input)throws Exception {
  input=input.trim();if(input.length()>4096||input.isEmpty())throw new IOException("Enter an HTTP(S) URL or hostname");
  if(!input.matches("(?i)^https?://.*")) {
   if(input.contains("://"))throw new IOException("Only HTTP(S) URLs supported");
   input="https://"+input;
  }
  URL u=new URL(input);
  if(!u.getProtocol().equalsIgnoreCase("http")&&!u.getProtocol().equalsIgnoreCase("https"))throw new IOException("Only HTTP(S) URLs supported");
  String h=normalize(u.getHost());if(h.length()>253||h.isEmpty()||h.indexOf('.')<1)throw new IOException("Enter a valid website hostname");
  return h;
 }
 static String matches(String host,Set<String> list) {
  while(host.contains(".")){if(list.contains(host))return host;host=host.substring(host.indexOf('.')+1);}
  return null;
 }
}
