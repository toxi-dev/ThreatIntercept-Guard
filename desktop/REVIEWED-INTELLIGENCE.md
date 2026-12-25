# Reviewed threat intelligence

Guard's local reviewed knowledge learns **exact SHA-256 identifiers**, not a
model of every process. It saves verdicts from explicit human review as
context only, and can correlate future inspections with that context. A
report never proves malware, marks a file safe, overrides a verified engine,
permits automatic isolation or authorizes irreversible deletion. Existing
independently developed engine detection and quarantine eligibility checks
remain unchanged. The harmless EICAR testing digest is not accepted into
reviewed knowledge.

Use **Review selected hash** on a completed scan finding, or **Review a
SHA-256** in the Threat intelligence controls. Choose reported malicious or
false positive, then explicitly confirm. Use **Reviewed knowledge** to revise
or revoke a previous review, import or export a contribution. Local history
uses the existing per-user private SQLite intelligence database with bounded
tables. A repeated identical review is deduplicated; a revision records
changed evidence/verdict, and revoke retains an auditable tombstone. A
false-positive or revoked local review does not suppress other sources or
engine detections. Imported assertions remain visibly unverified, separate
from the user's own reviews and source metadata.

The existing ClamAV integration, Microsoft Defender integration, user
SHA-256 lists, and official MalwareBazaar metadata update remain separate
evidence channels. Additional community claims are not a replacement for
those channels. No online scanner receives local samples or digests.

## Contribution packet v1

A user explicitly selects 1–25 local reviews and accepts export consent. Guard
creates a new local JSON file (maximum 24 KiB), never overwrites an existing
file, and never automatically uploads it. A digest can identify a known file;
share only with an authorized reviewer. No raw bytes, file names, paths,
accounts, usernames, process identifiers, private command lines, signatures
containing arbitrary text, or free-text notes are included. A separate
authenticated server receipt/submitter account belongs **outside** this schema.
A record's UUID links subsequent revisions/revocations, not a device ID.

Exact example (synthetic digest, not a malware claim):

~~~json
{
  "schema": 1,
  "product": "ThreatIntercept Guard",
  "records": [
    {
      "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "verdict": "malicious",
      "evidence": "user_review",
      "confidence": "user_reported",
      "reviewed_at": "2026-12-25T22:54:01Z",
      "record_id": "12345678-9abc-4def-8123-456789abcdef",
      "revision": 1
    }
  ]
}
~~~

- **schema** integer exactly 1 (not boolean); **product** exact string.
- **sha256** exactly 64 lowercase hex characters; harmless EICAR refused.
- **verdict** malicious, false_positive, or revoked.
- **evidence** user_review, trusted_hash_match, engine_detection,
  multiple_reported_matches, or process_observation. Every category is only a
  *claim* until independently verified by the receiving organization.
- **confidence** user_reported for user_review/process_observation or
  corroboration_claimed for trusted_hash_match/engine_detection/
  multiple_reported_matches. Neither category grants trust.
- **reviewed_at** valid UTC YYYY-MM-DDTHH:MM:SSZ; exact timestamp sent only in
  an explicitly exported contribution.
- **record_id** canonical lower-case UUIDv4; **revision** integer 1–2147483647.

Reject unknown fields, duplicate JSON keys, malformed or oversized packets,
duplicate IDs within one packet, and conflicting same-ID/revision data. A
record ID cannot be reassigned to another SHA-256. A recipient may import the
latest standalone snapshot at any revision/verdict (including revoke).
Exact replays deduplicate and stale revisions cannot resurrect revoked
claims. Subsequent greater revisions replace only that imported assertion.
A remote packet cannot overwrite the user's own local record; re-import of
an exact historical local revision is a harmless duplicate.

## Shared review service

Unverified submitted packets need independently authenticated submitters,
bounded ingestion, duplicate and conflict detection, access-controlled
review/revocation, and independent curation before even a contextual feed
can be published. Distribute curated feeds using a separately authenticated,
versioned and signed channel; **never** promote submissions directly into
trusted engine or automatic-remediation policy. Guard v1 imports all these
packets as context, regardless of claimed evidence, and does not infer a
trusted feed from them. Receipt/publication/signing infrastructure is not
provided by the local review module.
