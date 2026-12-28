package org.threatintercept.guard;

/** Honest coverage state for the real foreground monitor, not a whole-device guarantee. */
final class ProtectionHealth {
    static final long STALE_MS=120000L;
    static String state(boolean running, boolean paused, boolean failed, long heartbeat, long now, int passes, int pending, int skipped) {
        if(!running)return "Live protection is off";
        if(paused)return "Protection paused";
        if(failed)return "Limited protection coverage";
        if(heartbeat>0 && (now<heartbeat || now-heartbeat>=STALE_MS))return "Waiting for inspection progress";
        if(heartbeat==0 || passes==0 || pending>0)return "Initial or pending inspection";
        if(skipped>0)return "Monitoring with exclusions";
        return "Accessible storage monitoring";
    }
    static boolean ready(String state){return "Accessible storage monitoring".equals(state);}
}
