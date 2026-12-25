"""Small synthetic process fixtures and actual background-session life cycle.

Never sweeps the physical host or runs an executable from a suspicious image.
"""
import hashlib, os, tempfile, threading, time, unittest
from pathlib import Path
from unittest.mock import patch, Mock
from guard import background, background_process as bp, core, intel, monitor, process_activity as pa, reviewed_intel

def row(pid,start='1',image='/tmp/demo.exe',identity=None):
    return pa.Process(pid,1,'qa-fixture',start,image,1.,1024,identity)

def snap(*rows,partial=False):return pa.Snapshot(0,rows,partial)

class Clock:
    def __init__(self):self.now=100.
    def __call__(self):return self.now
    def advance(self,n):self.now+=n

def token(row):return ((row.image,(row.image,1)),2)

def assessment(row,status='No engine match (not proof of safety)'):
    return pa.Assessment(status,hashlib.sha256(row.image.encode()).hexdigest(),2,('harmless fixture',),'fixture','',token(row)[0][1])

class ObserverTests(unittest.TestCase):
    def make(self,snapshots,inspect=None,precheck=token,revision=None):
        self.events=[];self.status=[];self.clock=Clock();self.cancel=threading.Event()
        it=iter(snapshots)
        self.snapshot=Mock(side_effect=lambda:next(it))
        self.inspect=Mock(side_effect=inspect or (lambda row,engine,cancel:assessment(row)))
        return bp.Observer(lambda *a:self.events.append(a),self.status.append,self.cancel,snapshot=self.snapshot,
                           inspect=self.inspect,precheck=precheck,clock=self.clock,revision=revision or (lambda:()))
    def test_opt_in_loop_interval_cap_dedup_and_exit(self):
        a,b=row(1,image='/tmp/a.exe'),row(2,image='/tmp/b.exe')
        obs=self.make([snap(a,b),snap(a,b),snap(a),snap(row(1,'2',a.image))])
        self.assertTrue(obs.tick(core.Engine()))
        self.assertEqual(self.inspect.call_count,1)
        self.assertFalse(obs.tick(core.Engine()));self.assertEqual(self.snapshot.call_count,1)
        self.clock.advance(bp.INTERVAL);obs.tick(core.Engine())
        self.assertEqual(self.inspect.call_count,2);self.assertEqual(len(obs.pending),0)
        self.clock.advance(bp.INTERVAL);obs.tick(core.Engine())
        self.assertEqual(self.inspect.call_count,2)
        self.clock.advance(bp.INTERVAL);obs.tick(core.Engine())
        # PID reused but exact unchanged image fingerprint was already analysed.
        self.assertEqual(self.inspect.call_count,2)
        self.cancel.set();self.clock.advance(bp.INTERVAL)
        self.assertFalse(obs.tick(core.Engine()));self.assertEqual(self.snapshot.call_count,4)
        self.assertEqual(self.events,[])
    def test_priority_queue_bounds_and_review_only(self):
        rows=[row(i+1,image=f'/usr/bin/file{i}.exe') for i in range(99)]+[row(200,image='/tmp/priority.exe')]
        obs=self.make([snap(*rows,partial=True)],inspect=lambda r,e,c:assessment(r,'Reported hash match (review)'))
        obs.tick(core.Engine())
        self.assertEqual(self.inspect.call_count,1)
        self.assertEqual(self.inspect.call_args.args[0].pid,200)
        self.assertLessEqual(len(obs.pending),bp.QUEUE_LIMIT)
        self.assertEqual(self.events[0][2],'review')
        summary=self.status[0]
        self.assertTrue(summary['partial'])
        self.assertNotIn('priority.exe',str(summary))
        self.assertNotIn('qa-fixture',str(summary))
    def test_baseline_changed_identity_feed_revision_and_race(self):
        a=row(1,image='/tmp/a.exe',identity=(1,3))
        b=row(1,image='/tmp/a-new.exe',identity=(1,4))
        versions=iter([(0,()),(0,()),(1,())])
        obs=self.make([snap(a),snap(b),snap(b)],revision=lambda:next(versions),inspect=lambda r,e,c:assessment(r,'User-reported hash (review)'))
        obs.tick(core.Engine());self.clock.advance(bp.INTERVAL);obs.tick(core.Engine())
        self.assertEqual(self.inspect.call_count,2);self.assertEqual(len(self.events),2)
        self.clock.advance(bp.INTERVAL);obs.tick(core.Engine())
        self.assertEqual(self.inspect.call_count,3) # review/feed update may alter evidence
        self.assertEqual(len(self.events),2) # same digest/review notification dedup
        bad=self.make([snap(a)],inspect=lambda r,e,c:pa.Assessment('Engine detection (file only)','a'*64,2,file_id=('changed',)))
        bad.tick(core.Engine());self.assertEqual(self.events,[]);self.assertEqual(bad.errors,1)
    def test_over_budget_does_not_read_file_or_start_cli(self):
        a=row(1,image='/tmp/huge.exe')
        obs=self.make([snap(a)],precheck=lambda r:(token(r)[0],bp.HASH_BYTES+1))
        obs.tick(core.Engine());self.assertEqual(self.inspect.call_count,0)
        class WouldRunCli(core.CliEngine):
            def __init__(self):self.version='fixture'
            def scan(self,*_):raise AssertionError('Background process observer must not launch CLI scanner')
        obs=self.make([snap(a)])
        obs.tick(WouldRunCli())
        self.assertIs(type(self.inspect.call_args.args[1]),core.Engine)
    def test_failed_sample_does_not_busy_loop_or_claim_complete(self):
        obs=self.make([])
        obs.tick(core.Engine())
        self.assertTrue(self.status[-1]['partial']);self.assertEqual(obs.errors,1)
        self.assertFalse(obs.tick(core.Engine()))
    def test_real_bounded_hash_with_local_user_review(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);p=base/'fixture.exe';data=b'harmless process fixture';p.write_bytes(data)
            r=row(1,image=str(p));cancel=threading.Event();digest=hashlib.sha256(data).hexdigest()
            with patch.object(core,'STATE',base/'state'):
                reviewed_intel.review_digest(digest,verdict='malicious',evidence='process_observation',confirmed=True)
                before=bp._feed_revision()
                actual=pa.inspect_image(r,core.Engine(),cancel,reader=lambda _:r,max_bytes=bp.HASH_BYTES,read_seconds=bp.HASH_SECONDS)
                self.assertEqual(actual.digest,digest);self.assertEqual(actual.status,'User-reported hash (review)')
                self.assertEqual(p.read_bytes(),data)
                reviewed_intel.review_digest(digest,verdict='false_positive',evidence='user_review',confirmed=True)
                self.assertNotEqual(before,bp._feed_revision())
                actual=pa.inspect_image(r,core.Engine(),cancel,reader=lambda _:r,max_bytes=bp.HASH_BYTES,read_seconds=bp.HASH_SECONDS)
                self.assertNotEqual(actual.status,'User-reported hash (review)')
                self.assertTrue(p.exists())

class WorkerConsentTests(unittest.TestCase):
    def test_separate_authorization_required(self):
        with tempfile.TemporaryDirectory() as d,patch.object(core,'STATE',Path(d)/'state'), patch.object(Path,'home',return_value=Path(d)):
            base=background.directory(True);folder=Path(d)/'Downloads';folder.mkdir()
            policy=monitor.Policy((folder,),native_notifications=False)
            with self.assertRaises(ValueError):background._reserve(base,policy,False,True)
            with self.assertRaises(ValueError):background._reserve(base,policy,False,'true')
            session,data=background._reserve(base,policy,False)
            self.assertIs(data['process_observation_authorized'],False)
            self.assertIsNone(data['process_health'])
            self.assertTrue(background.request_stop())
    def test_opt_in_process_observer_is_coupled_to_existing_worker(self):
        with tempfile.TemporaryDirectory() as d,patch.object(core,'STATE',Path(d)/'state'),patch.object(Path,'home',return_value=Path(d)):
            base=background.directory(True)
            policy=monitor.Policy((),native_notifications=False,scope='device')
            session,_=background._reserve(base,policy,False,True);events=[];written=[]
            # A synthetic device worker with no disk sweep; exercise the real
            # background control lifetime and process alert/status hooks.
            class FakeDeviceMonitor:
                def __init__(self,p,emit,cancel):
                    self.policy=p;self.event=emit;self.cancel=cancel;self.alerts=0;self.last_notify=0
                    self.alert_writer=written.append;self.notifier=lambda _:False
                def run(self):
                    self.event('running',{'engine':'fixture','version':'','scope':'device'})
                    self.cycle(core.Engine())
                    self.cancel.set()
                    self.event('stopped',{'scanned':0,'alerts':self.alerts})
                def cycle(self,engine):events.append('file slice')
            class FixtureObserver:
                def __init__(self,report,status,cancel):
                    self.report=report;self.status=status
                def tick(self,engine):
                    events.append('process slice')
                    r=row(1,image='/tmp/qa fixture')
                    self.report(r,assessment(r,'Engine detection (file only)'),'detected')
                    self.status({'observed':1,'unavailable':0,'samples':1,'queued':0,'inspected':1,'skipped':0,'errors':0,'alerts':1,'partial':False,'warning':'fixture','sample_time':time.time()})
            # No remediation or OS notification; fixture result is inert text.
            with patch.object(monitor,'DeviceMonitor',FakeDeviceMonitor),patch.object(bp,'Observer',FixtureObserver),patch.object(monitor,'remediate',side_effect=AssertionError('Never remediate a running process')):
                self.assertEqual(background._run_session(base,session,threading.Event()),0)
            s=background.snapshot()
            self.assertFalse(s['active']);self.assertEqual(events,['file slice','process slice'])
            self.assertEqual(s['process_health']['inspected'],1);self.assertEqual(s['alerts'],1)
            self.assertEqual(len(written),1);self.assertIsNone(written[0]['quarantine_id'])
            self.assertIn('notification only',written[0]['action'])
            self.assertNotIn('qa fixture',str(s['process_health']))

if __name__=='__main__':unittest.main()
