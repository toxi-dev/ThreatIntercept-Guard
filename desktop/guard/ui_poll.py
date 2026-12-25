"""One outstanding bounded-result background read; the Tk caller never waits."""
from __future__ import annotations
import threading, time

class Poll:
    def __init__(self):
        self._lock=threading.Lock();self._running=False;self._result=None;self._generation=0
    def invalidate(self):
        # Explicit user actions can synchronously re-read authoritative state.
        # Discard earlier observations rather than applying stale results later.
        with self._lock:self._generation+=1;self._result=None
    def request(self,fn):
        with self._lock:
            if self._running or self._result is not None:return False
            self._running=True;generation=self._generation
        def run():
            try:result=(True,fn(),time.monotonic())
            except Exception as e:result=(False,type(e).__name__,time.monotonic())
            with self._lock:
                if generation==self._generation:self._result=result
                self._running=False
        threading.Thread(target=run,daemon=True).start();return True
    def take(self):
        with self._lock:
            result=self._result;self._result=None
            return result
