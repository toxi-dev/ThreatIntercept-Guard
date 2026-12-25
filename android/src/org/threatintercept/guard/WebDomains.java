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
 static final class Link {
  final String host; final boolean ip,credentials,http,international,port;
  Link(String h,boolean ip,boolean credentials,boolean http,boolean international,boolean port){host=h;this.ip=ip;this.credentials=credentials;this.http=http;this.international=international;this.port=port;}
 }
 static Link parseLink(String input)throws Exception {
  input=input.replaceAll("^ +| +$","");
  if(input.length()>4096||input.isEmpty())throw new IOException("Invalid link");
  for(int n=0;n<input.length();){int c=input.codePointAt(n);n+=Character.charCount(c);
   int t=Character.getType(c);
   if(Character.isWhitespace(c)||Character.isSpaceChar(c)||t==Character.CONTROL||t==Character.FORMAT||t==Character.SURROGATE||c==92)throw new IOException("Invalid or ambiguous URL");
  }
  boolean explicit=input.matches("(?i)^https?://.*");
  if(!explicit){if(input.contains("://")||input.startsWith("/")||input.startsWith("@"))throw new IOException("Only HTTP(S) URLs supported");input="https://"+input;}
  URL u=new URL(input);
  if(!u.getProtocol().equalsIgnoreCase("http")&&!u.getProtocol().equalsIgnoreCase("https"))throw new IOException("Only HTTP(S) URLs supported");
  String authority=u.getAuthority(),raw=u.getHost();
  if(authority==null||raw==null||raw.isEmpty()||authority.endsWith(":")||authority.indexOf('@')!=authority.lastIndexOf('@')||authority.substring(authority.lastIndexOf('@')+1).contains("%"))throw new IOException("Ambiguous destination");
  String endpoint=authority.substring(authority.lastIndexOf('@')+1);String suffix=endpoint.substring(raw.length());if(!suffix.isEmpty()&&!suffix.matches(":[0-9]{1,5}"))throw new IOException("Invalid port");
  int port=u.getPort();if(port==0||port>65535||port< -1)throw new IOException("Invalid port");
  String h;boolean ip=false;
  if(raw.startsWith("[")&&raw.endsWith("]")){
   String literal=raw.substring(1,raw.length()-1);
   if(!literal.contains(":")||!literal.matches("[0-9a-fA-F:.]+"))throw new IOException("Invalid IP");
   // Numeric IPv6 literals are parsed locally; never pass a DNS name to InetAddress.
   InetAddress.getByName(literal);h=literal.toLowerCase(Locale.ROOT);ip=true;
  }else{
   h=normalize(raw);
   if(!raw.matches("\\p{ASCII}*")&&!IDN.toUnicode(h).toLowerCase(Locale.ROOT).equals(java.text.Normalizer.normalize(raw.endsWith(".")?raw.substring(0,raw.length()-1):raw,java.text.Normalizer.Form.NFC).toLowerCase(Locale.ROOT)))throw new IOException("Ambiguous IDN");
   String[] parts=h.split("\\.",-1);
   if(parts.length==4&&h.matches("[0-9.]+")){ip=true;for(String part:parts)if(!part.matches("0|[1-9][0-9]{0,2}")||Integer.parseInt(part)>255)throw new IOException("Invalid IP");}
   else{
    if(h.length()>253||parts.length<2||!parts[parts.length-1].matches("[a-z][a-z0-9-]*")||h.matches("(?i)(?:0x[0-9a-f]+|[0-9]+)(?:\\.(?:0x[0-9a-f]+|[0-9]+))*"))throw new IOException("Invalid domain");
    for(String part:parts)if(!part.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"))throw new IOException("Invalid label");
   }
  }
  boolean http=explicit&&u.getProtocol().equalsIgnoreCase("http");
  boolean international=false;for(String part:h.split("\\."))if(part.startsWith("xn--"))international=true;
  return new Link(h,ip,u.getUserInfo()!=null,http,international,port!=-1&&port!=(http?80:443));
 }
 static String host(String input)throws Exception{return parseLink(input).host;}
 static String inspect(String input,Set<String> domains,boolean ready)throws Exception{
  Link link=parseLink(input);String h=link.host;
  if(h.equals(TEST))return "Test domain detected. This harmless reserved hostname validates the local checker.";
  StringBuilder out=new StringBuilder("Destination: ").append(h).append("\n");
  if(matches(h,domains)!=null)out.append("WARNING: listed malicious domain or subdomain. Do not visit.");
  else if(link.ip)out.append("Review: IP address is outside the domain list's coverage.");
  else if(domains.isEmpty())out.append("No usable threat list. Refresh before relying on domain matching.");
  else if(!ready)out.append("No match in last validated list; list is stale. Refresh recommended.");
  else out.append("Not listed. This does not establish safety.");
  if(link.credentials)out.append("\nLink contains user information before @; the actual destination is shown above.");
  if(link.http)out.append("\nPlain HTTP is not encrypted.");
  if(link.ip)out.append("\nDirect IP address; a domain warning list cannot establish its reputation.");
  if(link.international)out.append("\nInternationalized domain (punycode); verify the spelling independently.");
  if(link.port)out.append("\nNon-default port; verify that this is expected.");
  return out.append("\nChecked locally; link not opened or uploaded.").toString();
 }
 static String matches(String host,Set<String> list) {
  while(host.contains(".")){if(list.contains(host))return host;host=host.substring(host.indexOf('.')+1);}
  return null;
 }
}
