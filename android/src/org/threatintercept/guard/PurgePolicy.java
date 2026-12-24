package org.threatintercept.guard;

/** Permanent deletion is permitted only for an explicitly enabled, trusted exact match,
 * after a confirmed recoverable move with the same digest. The vault eraser independently
 * checks that the actual quarantined file is owned and its digest still matches. */
final class PurgePolicy {
 static boolean allowed(boolean optedIn,boolean trustedExact,String status,String inspectedHash,boolean quarantined,boolean quarantinedConfirmed,String vaultHash){
  return optedIn&&trustedExact&&"HASH MATCH".equals(status)&&inspectedHash!=null&&inspectedHash.matches("[a-f0-9]{64}")&&!ScanEngine.EICAR_SHA256.equals(inspectedHash)&&quarantined&&quarantinedConfirmed&&inspectedHash.equals(vaultHash);
 }
}
