package org.threatintercept.guard;
public final class ProtectionHealthTest {
 public static void main(String[] args) {
   check("Live protection is off",false,false,false,0,500,0,0,0);
   check("Protection paused",true,true,false,400,500,2,0,0);
   check("Limited protection coverage",true,false,true,400,500,2,0,0);
   check("Waiting for inspection progress",true,false,false,400,121000,2,0,0);
   check("Waiting for inspection progress",true,false,false,501,500,2,0,0);
   check("Initial or pending inspection",true,false,false,0,500,0,0,0);
   check("Initial or pending inspection",true,false,false,400,500,0,0,0);
   check("Initial or pending inspection",true,false,false,400,500,1,1,0);
   check("Monitoring with exclusions",true,false,false,400,500,1,0,1);
   check("Accessible storage monitoring",true,false,false,400,500,1,0,0);
   System.out.println("PASS: foreground coverage state, initial scan, queued work, exclusions, stale heartbeat");
 }
 static void check(String expected,boolean running,boolean paused,boolean failed,long heartbeat,long now,int passes,int pending,int skipped) {
  String actual=ProtectionHealth.state(running,paused,failed,heartbeat,now,passes,pending,skipped);
  if(!expected.equals(actual)||ProtectionHealth.ready(actual)!=expected.equals("Accessible storage monitoring"))throw new AssertionError(expected+" != "+actual);
 }
}
