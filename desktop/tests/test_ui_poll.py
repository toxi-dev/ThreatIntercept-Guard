"""Non-Tk tests for bounded single-flight poll requests and feed equivalence."""
import threading,time,unittest
from guard import ui_poll,web

class PollTests(unittest.TestCase):
    def test_slow_status_never_blocks_main_caller(self):
        entered=threading.Event();release=threading.Event()
        p=ui_poll.Poll()
        def blocking():
            entered.set();release.wait(2)
            return "finished"
        try:
            t=time.perf_counter();self.assertTrue(p.request(blocking))
            self.assertTrue(entered.wait(.5))
            for _ in range(50):
                self.assertFalse(p.request(blocking));self.assertIsNone(p.take())
            self.assertLess(time.perf_counter()-t,.5)
        finally:release.set()
        deadline=time.monotonic()+1;result=None
        while result is None and time.monotonic()<deadline:result=p.take();time.sleep(.01)
        self.assertEqual(result[1],"finished")
    def test_stale_poll_cannot_overwrite_authoritative_read(self):
        p=ui_poll.Poll();release=threading.Event();done=threading.Event()
        def read():
            release.wait(2);done.set();return "obsolete"
        p.request(read);p.invalidate();release.set();self.assertTrue(done.wait(1))
        end=time.monotonic()+1
        while not p.request(lambda:"fresh") and time.monotonic()<end:time.sleep(.01)
        result=None
        while result is None and time.monotonic()<end:result=p.take();time.sleep(.01)
        self.assertEqual(result[1],"fresh")

class FeedTests(unittest.TestCase):
    def test_full_size_ascii_corpus_and_unicode_validation(self):
        # Fictional offline hostnames; no DNS activity.
        values=[f"fixture-{i}.example.net" for i in range(130308)]
        values+=["MÜNCHEN.example.net","Upper-Case.example.net.","duplicate.example.net","duplicate.example.net"]
        raw=("\n".join(values)+"\n").encode()
        got=web.parse_feed(raw)
        expected=frozenset(web.ascii_host(v) for v in values)
        self.assertEqual(expected,got)
        for value in ("bad..example.net","a"*64+".example.net","x_.example.net"):
            with self.assertRaises(ValueError):web.parse_feed(value.encode(),minimum=1)
    def test_deferred_load(self):
        from pathlib import Path
        import tempfile
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"feed";values=[f"fixture-{i}.example.net" for i in range(1001)]
            p.write_text("\n".join(values))
            store=web.ListStore(p,load=False)
            self.assertFalse(store.domains)
            store.load_cached();self.assertEqual(store.domains,frozenset(values))
