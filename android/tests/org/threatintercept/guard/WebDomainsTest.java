package org.threatintercept.guard;
import java.io.*;
import java.util.*;
import java.nio.charset.StandardCharsets;
public final class WebDomainsTest {
 static void require(boolean valid,String message){if(!valid)throw new AssertionError(message);}
 static byte[] bytes(String s){return s.getBytes(StandardCharsets.UTF_8);}
 public static void main(String[] args)throws Exception {
  WebDomains parser=new WebDomains(new FileInputStream(args[0]));
  Set<String> list=parser.parse(bytes("blocked.sample.net\n"),1);
  require(list.size()==1,"valid fixture");
  require(WebDomains.matches("sub.blocked.sample.net",list)!=null,"child domain");
  require(WebDomains.matches("notblocked.sample.net",list)==null,"no suffix confusion");
  require(WebDomains.matches("blocked.sample.net.safe.example",list)==null,"no prefix confusion");
  for(String blocked:Arrays.asList("co.uk","github.io","example.com","com","*.host.net","invalid.local")){
   try{parser.parse(bytes(blocked),1);throw new AssertionError("accepted "+blocked);}catch(IOException expected){}
  }
  require(WebDomains.host("https://safe.sample.net/a?x=1").equals("safe.sample.net"),"path excluded");
  require(WebDomains.host("https://safe.example@blocked.sample.net").equals("blocked.sample.net"),"userinfo cannot disguise host");
  require(WebDomains.host("sub.blocked.sample.net.").equals("sub.blocked.sample.net"),"terminal dot");
  try{WebDomains.host("file:///data/example");throw new AssertionError("file URL accepted");}catch(IOException expected){}
  String result=WebDomains.inspect("http://user:secret@sub.blocked.sample.net:8080/path?token=private",list,true);
  for(String phrase:Arrays.asList("Destination: sub.blocked.sample.net","WARNING:","before @","Plain HTTP","Non-default port"))require(result.contains(phrase),phrase);
  for(String secret:Arrays.asList("secret","token","private"))require(!result.contains(secret),"private URL data");
  require(WebDomains.inspect("notblocked.sample.net",list,true).contains("Not listed"),"suffix boundary");
  require(WebDomains.inspect("https://xn--bcher-kva.example",list,true).contains("punycode"),"IDN");
  require(WebDomains.inspect("https://192.0.2.1",list,true).contains("IP address"),"IPv4");
  require(WebDomains.inspect("https://[2001:db8::1]",list,true).contains("IP address"),"IPv6");
  require(WebDomains.inspect("safe.sample.net",list,false).contains("stale"),"stale list");
  require(WebDomains.inspect("https://account@safe.sample.net",Collections.emptySet(),false).contains("before @"),"offline warning");
  for(String bad:Arrays.asList("file:///tmp/x","https://blocked.sample.net\\@safe.sample.net","https://blocked.sample.net/%20\n","https://safe.sample.net@x@blocked.sample.net","https://%62locked.sample.net","https://safe.sample.net:0","https://safe.sample.net:65536","https://safe.sample.net:+443","https://0177.0.0.1","https://0x7f.0x0.0x0.0x1","https://faß.example")){
   boolean rejected=false;try{WebDomains.parseLink(bad);}catch(Exception expected){rejected=true;}require(rejected,"accepted "+bad);
  }
  System.out.println("PASS: domain list bounds, public suffix protection, exact host and label boundaries, URL parsing.");
 }
}
