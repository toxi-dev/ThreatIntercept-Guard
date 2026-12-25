package org.threatintercept.guard;
import java.security.*;import java.nio.charset.StandardCharsets;import java.io.*;import java.util.*;
public final class ReleaseTest {
 static byte[] sign(byte[] data,PrivateKey key)throws Exception{Signature s=Signature.getInstance("SHA256withRSA");s.initSign(key);s.update(data);return s.sign();}
 static void fail(byte[] p,byte[] sig,PublicKey key,long installed)throws Exception{try{ReleaseCheck.verifyManifest(p,sig,key,installed);throw new AssertionError("Invalid manifest accepted");}catch(IOException|SignatureException expected){}}
 public static void main(String[] args)throws Exception{
  KeyPairGenerator g=KeyPairGenerator.getInstance("RSA");g.initialize(2048);KeyPair k=g.generateKeyPair();String json="{\"schema\":1,\"product\":\"ThreatIntercept Guard\",\"platform\":\"android\",\"version\":\"0.1.3\",\"version_code\":4,\"asset_url\":\"https://github.com/toxi-dev/ThreatIntercept-Guard/releases/download/v0.1.3/guard.apk\",\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"size\":1024}";byte[] p=json.getBytes(StandardCharsets.UTF_8),sig=sign(p,k.getPrivate());if(ReleaseCheck.verifyManifest(p,sig,k.getPublic(),3).size!=1024)throw new AssertionError();try{ReleaseCheck.verifyManifest(p,sig,k.getPublic(),4);throw new AssertionError("Equal version offered as an update");}catch(ReleaseCheck.NoUpdate expected){}fail(p,sig,k.getPublic(),5); byte[] altered=json.replace("1024","2048").getBytes(StandardCharsets.UTF_8);fail(altered,sig,k.getPublic(),3);byte[] wrong=json.replace("github.com","example.invalid").getBytes(StandardCharsets.UTF_8);fail(wrong,sign(wrong,k.getPrivate()),k.getPublic(),3);System.out.println("Manifest fixture: valid signed release, tamper, downgrade, unapproved URL rejection");
 }
}
