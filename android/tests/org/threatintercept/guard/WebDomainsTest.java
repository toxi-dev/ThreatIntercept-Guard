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
  System.out.println("PASS: domain list bounds, public suffix protection, exact host and label boundaries, URL parsing.");
 }
}
