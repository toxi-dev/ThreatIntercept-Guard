"""Harmless fixtures only: reviewed claims must not grant remediation authority."""
from pathlib import Path
import hashlib, json, os, tempfile, threading, unittest, uuid
from unittest.mock import patch
from guard import core, intel, monitor, reviewed_intel as knowledge

class ReviewedIntelTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.state=self.root/"state"
        self.patch=patch.object(core,"STATE",self.state);self.patch.start()
        self.sample=self.root/"harmless.txt"
        self.sample.write_bytes(b"Harmless test fixture for user review")
        self.sha=hashlib.sha256(self.sample.read_bytes()).hexdigest()

    def tearDown(self):
        self.patch.stop();self.temp.cleanup()

    def packet(self,*records):
        return json.dumps(dict(schema=1,product="ThreatIntercept Guard",records=list(records)),
                          separators=(",",":")).encode()

    def record(self, **kw):
        base=dict(sha256=self.sha,verdict="malicious",evidence="user_review",
                  confidence="user_reported",reviewed_at="2026-12-25T22:54:01Z",
                  record_id=str(uuid.uuid4()),revision=1)
        return dict(base,**kw)

    def finding(self,engine=None):
        findings=[];core.scan([self.sample],engine or core.Engine(),threading.Event(),
                              lambda item,_:findings.append(item))
        return findings[0]

    def test_explicit_local_review_and_dedup_without_feeds(self):
        self.assertIsNone(knowledge.lookup(self.sha))
        with self.assertRaises(ValueError):
            knowledge.review_digest(self.sha)
        r=knowledge.review_digest(self.sha.upper(),confirmed=True)
        self.assertEqual(r["revision"],1)
        self.assertEqual(r["confidence"],"user_reported")
        self.assertEqual(knowledge.lookup(self.sha),r)
        self.assertEqual(knowledge.review_digest(self.sha,confirmed=True),r)
        self.assertEqual(knowledge.counts(),dict(local=1,imported=0,history=1))
        self.assertEqual(intel.sources(),[])
        with intel.snapshot() as db:
            self.assertEqual(knowledge.generation(db),1)
            self.assertEqual(intel.revision(db),(("reviewed_intelligence_generation",1),))
        r2=knowledge.review_digest(self.sha,evidence="process_observation",confirmed=True)
        self.assertEqual((r2["record_id"],r2["revision"]),(r["record_id"],2))
        with intel.snapshot() as db:self.assertEqual(knowledge.generation(db),2)

    def test_local_advisory_learns_review_only_never_auto_isolates(self):
        knowledge.review_digest(self.sha,evidence="engine_detection",confirmed=True)
        item=self.finding()
        self.assertEqual(item.status,"review")
        self.assertFalse(item.confirmed)
        self.assertFalse(core.review_candidate(item))
        self.assertTrue(any("previously reported this exact SHA-256" in ev for ev in item.evidence))
        with self.assertRaises(ValueError):core.quarantine(item)
        # Existing opt-in review isolation still must not act on this claim alone.
        result,detail=monitor.remediate(item,monitor.Policy((),confirmed="purge",isolate_review=True,scope="device"))
        self.assertEqual(result,"Notification only; file unchanged")
        self.assertIsNone(detail)
        self.assertTrue(self.sample.exists())

    def test_false_positive_and_revocation_never_override_other_evidence(self):
        r=knowledge.review_digest(self.sha,confirmed=True)
        fp=knowledge.review_digest(self.sha,"false_positive",confirmed=True)
        self.assertEqual(fp["record_id"],r["record_id"]);self.assertEqual(fp["revision"],2)
        self.assertEqual(self.finding().status,"hash_only")
        class Engine(core.Engine):
            def scan(self,f,cancel,size):return core.EngineResult("detected","Harmless fixture classification")
        self.assertTrue(self.finding(Engine()).confirmed)
        intel.replace_source("External public indicators","Test metadata",(self.sha+"\n").encode())
        item=self.finding();self.assertEqual(item.status,"review")
        self.assertTrue(any("External public indicators" in ev for ev in item.evidence))
        self.assertTrue(any("does not override" in ev for ev in item.evidence))
        revoke=knowledge.review_digest(self.sha,"revoked",confirmed=True)
        self.assertEqual(revoke["revision"],3)
        self.assertEqual(knowledge.counts()["history"],3)
        self.assertEqual(self.finding().status,"review") # separate feed still active
        intel.remove_source("External public indicators")
        self.assertEqual(self.finding().status,"hash_only")
        with self.assertRaises(ValueError):
            knowledge.review_digest(hashlib.sha256(b"unknown").hexdigest(),"revoked",confirmed=True)

    def test_packet_only_sanitized_fields_with_explicit_consent(self):
        r=knowledge.review_digest(self.sha,evidence="multiple_reported_matches",confirmed=True)
        with self.assertRaises(ValueError):knowledge.make_packet([self.sha])
        data=knowledge.make_packet([self.sha],confirmed=True)
        self.assertEqual(knowledge.parse_packet(data),[r])
        obj=json.loads(data)
        self.assertEqual(set(obj),knowledge.PACKET_FIELDS)
        self.assertEqual(set(obj["records"][0]),knowledge.FIELDS)
        self.assertNotIn(str(self.sample).encode(),data)
        self.assertNotIn(self.sample.read_bytes(),data)
        self.assertEqual(r["confidence"],"corroboration_claimed")
        p=self.root/"contribution.json"
        with self.assertRaises(ValueError):knowledge.export_packet(p,[self.sha])
        with patch.object(intel.urllib.request,"build_opener",side_effect=AssertionError("unexpected network")):
            knowledge.export_packet(p,[self.sha],confirmed=True)
        self.assertEqual(knowledge.read_packet_file(p),data)
        with self.assertRaises(FileExistsError):knowledge.export_packet(p,[self.sha],confirmed=True)
        self.assertEqual(p.read_bytes(),data)
        if os.name!="nt":self.assertEqual(p.stat().st_mode & 0o077,0)
        self.assertNotIn(str(self.sample).encode(),intel.db_path().read_bytes())
        with self.assertRaises(ValueError):
            knowledge.make_packet([self.sha,self.sha],confirmed=True)

    def test_import_only_advisory_dedup_and_revoke(self):
        r=self.record()
        data=self.packet(r)
        with self.assertRaises(ValueError):knowledge.import_packet(data)
        self.assertEqual(knowledge.import_packet(data,confirmed=True),dict(updated=1,duplicates=0,stale=0))
        self.assertEqual(knowledge.import_packet(data,confirmed=True),dict(updated=0,duplicates=1,stale=0))
        self.assertIsNone(knowledge.lookup(self.sha))
        self.assertEqual(knowledge.counts(),dict(local=0,imported=1,history=0))
        item=self.finding();self.assertEqual(item.status,"review");self.assertFalse(item.confirmed)
        self.assertFalse(core.review_candidate(item))
        self.assertTrue(any("not independently authenticated" in ev for ev in item.evidence))
        self.assertEqual(monitor.remediate(item,monitor.Policy((),confirmed="purge",isolate_review=True,scope="device")),
                         ("Notification only; file unchanged",None))
        with self.assertRaises(ValueError):knowledge.make_packet([self.sha],confirmed=True)
        revoked=dict(r,revision=3,verdict="revoked")
        self.assertEqual(knowledge.import_packet(self.packet(revoked),confirmed=True)["updated"],1)
        self.assertEqual(self.finding().status,"hash_only")
        self.assertEqual(knowledge.import_packet(data,confirmed=True)["stale"],1)
        self.assertEqual(knowledge.list_reviews(imported=True),[revoked])

    def test_conflicting_import_rolls_back_whole_packet(self):
        r=self.record()
        knowledge.import_packet(self.packet(r),confirmed=True)
        new=self.record()
        conflicting=dict(r,verdict="false_positive")
        with self.assertRaises(ValueError):
            knowledge.import_packet(self.packet(new,conflicting),confirmed=True)
        self.assertEqual(knowledge.list_reviews(imported=True),[r])
        with self.assertRaises(ValueError):
            knowledge.import_packet(self.packet(dict(r,revision=2,sha256="a"*64)),confirmed=True)
        with intel.snapshot() as db:self.assertEqual(knowledge.generation(db),1)

    def test_import_cannot_overwrite_native_local_review(self):
        local=knowledge.review_digest(self.sha,confirmed=True)
        local2=knowledge.review_digest(self.sha,"false_positive",confirmed=True)
        self.assertEqual(knowledge.import_packet(self.packet(local),confirmed=True)["duplicates"],1)
        with self.assertRaises(ValueError):
            knowledge.import_packet(self.packet(dict(local2,revision=3,verdict="malicious")),confirmed=True)
        self.assertEqual(knowledge.lookup(self.sha),local2)
        self.assertEqual(knowledge.counts()["imported"],0)

    def test_strict_packet_schema_invalid_fields_and_bounds(self):
        for bad in [
            self.record(path="/private/test"),self.record(sha256=self.sha.upper()),
            self.record(sha256=core.EICAR_SHA),self.record(sha256="x"*64),
            self.record(record_id="not-uuid"),self.record(record_id=str(uuid.uuid1())),
            self.record(revision=True),self.record(revision=0),self.record(revision=knowledge.MAX_REVISION+1),
            self.record(reviewed_at="2026-02-31T12:00:00Z"),
            self.record(reviewed_at="2026-01-01T00:00:00+00:00"),
            self.record(verdict="safe"),self.record(evidence="payload"),self.record(confidence="trusted"),
            self.record(evidence="engine_detection"),self.record(evidence=["user_review"]),
        ]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                knowledge.parse_packet(self.packet(bad))
        data=self.packet(self.record())
        for bad in [data.replace(b'"schema":1',b'"schema":true'),
                    data.replace(b'"schema":1',b'"schema":1,"schema":1'),
                    b" "*knowledge.MAX_PACKET+b"{}",b"{}",b"\xff",b"["*5000+b"]"*5000,
                    self.packet(*[self.record() for _ in range(knowledge.MAX_PACKET_RECORDS+1)])]:
            with self.assertRaises(ValueError):knowledge.parse_packet(bad)
        r=self.record()
        with self.assertRaises(ValueError):knowledge.parse_packet(self.packet(r,r))
        self.assertEqual(knowledge.counts(),dict(local=0,imported=0,history=0))

    def test_corrupted_review_record_cannot_hide_actual_local_detection(self):
        knowledge.review_digest(self.sha,confirmed=True)
        with knowledge._write() as db:
            db.execute("UPDATE reviewed_local SET verdict='invalid' WHERE sha256=?",(self.sha,))
        class Engine(core.Engine):
            def scan(self,f,cancel,size):return core.EngineResult("detected","Harmless fixture classification")
        item=self.finding(Engine())
        self.assertTrue(item.confirmed)
        self.assertEqual(item.status,"detected")
        self.assertTrue(any("review data is unavailable" in ev for ev in item.evidence))

    def test_capacity_transactional_and_legacy_db(self):
        intel.replace_source("old","test metadata",(self.sha+"\n").encode())
        with intel.snapshot() as db:
            self.assertEqual(knowledge.generation(db),0)
            self.assertEqual(knowledge.advisories(db,self.sha),[])
        with patch.object(knowledge,"MAX_IMPORTED",1):
            with self.assertRaises(ValueError):
                knowledge.import_packet(self.packet(self.record(),self.record()),confirmed=True)
        self.assertEqual(knowledge.counts()["imported"],0)
        self.assertEqual(intel.sources()[0]["count"],1)

    def test_harmless_eicar_and_invalid_digest_not_learned(self):
        with self.assertRaises(ValueError):knowledge.review_digest(core.EICAR_SHA,confirmed=True)
        with self.assertRaises(ValueError):knowledge.review_digest("sensitive-password",confirmed=True)
        self.assertEqual(knowledge.counts()["local"],0)

if __name__=="__main__":unittest.main()
