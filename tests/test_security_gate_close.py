"""serve() rides out a stalled or failed nft, ip or sysctl instead of journaling it as a fault."""
import contextlib
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'opt'))
import ffn_security_runtime as runtime


class GateCloseTests(unittest.TestCase):
    def test_stalled_or_failed_close_is_a_reported_problem_not_an_exception(self):
        for error in (subprocess.TimeoutExpired(['nft','flush'],15), subprocess.CalledProcessError(1,['nft']),
                      OSError(2,'no nft'), runtime.NatError('nftables userspace is missing on the dataplane')):
            with self.subTest(error=type(error).__name__), patch.object(runtime,'close_gate',side_effect=error):
                problem=runtime.gate_close_problem()
        self.assertTrue(problem.startswith('Policy gate close failed: '))
        self.assertIn('nftables userspace', problem)

    def test_successful_close_reports_nothing(self):
        with patch.object(runtime,'close_gate') as close:
            self.assertIsNone(runtime.gate_close_problem())
        close.assert_called_once()

    def test_main_loop_never_journals_a_gate_close_timeout(self):
        """The three closes in serve() go through the helper; a raw TimeoutExpired
        would reach the catch-all and poison the collector's journal."""
        source=Path(runtime.__file__).read_text()
        body=source[source.index('def serve():'):]
        # stop_transit (the collector thread's own close, which has its own retry) and the final cleanup
        self.assertEqual(body.count('with lock():close_gate()'),2)
        self.assertGreaterEqual(body.count('gate_close_problem()'),3)


class LeaseRenewalTests(unittest.TestCase):
    """The lease follows the collector's health and is renewed before the tick waits for the network lock."""

    def test_lease_follows_fresh_collector_evidence_only(self):
        now=runtime.time.monotonic()
        self.assertTrue(runtime.lease_current(dict(ready=True,monotonic=now-1)))
        self.assertFalse(runtime.lease_current(dict(ready=False,monotonic=now)))
        self.assertFalse(runtime.lease_current(dict(ready=True,monotonic=now-4)))
        self.assertFalse(runtime.lease_current({}))

    def test_renewal_precedes_the_locked_drift_check(self):
        source=Path(runtime.__file__).read_text()
        body=source[source.index('def serve():'):]
        loop=body[body.index('while running:',body.index('collector.start()')):]
        self.assertLess(loop.index('lease_current(events)'),loop.index('with lock():'))
        self.assertLess(loop.index('with lock():'),loop.index('reason=drift(state)'))


STALL=subprocess.TimeoutExpired(['ip','netns','exec','ffn-data','nft','-j','list','ruleset'],15)


class Clock:
    """The runtime's `time`: sleeping is the only thing that passes it."""
    def __init__(self):self.now=1000.0;self.sleeps=0
    def monotonic(self):return self.now
    def sleep(self,seconds):
        self.sleeps+=1;self.now+=max(seconds,.01)
        if self.sleeps>500:raise AssertionError('serve() never reopened the gate')


class ServeTests(unittest.TestCase):
    """serve() itself over a real journal, with the kernel, the collector and the clock replaced.

    A command that outlives its budget says nothing about the policy, the sessions or the
    journal. The gate closes, the next tick looks again, and nothing is journaled: a journaled
    fault is refused by every later start, so one slow nft closed transit until the dataplane
    was rebooted."""

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'sessions.db';self.clock=Clock();self.gate=[];self.published=[]
        for name in ('SIGTERM','SIGINT'):
            number=getattr(signal,name);self.addCleanup(signal.signal,number,signal.getsignal(number))
        self.addCleanup(os.umask,os.umask(0o077))

    def serve(self,*,drift=lambda state:None,apply=None,run=lambda argv,text=None:''):
        """Run serve() until it admits traffic once; returns the gate's history."""
        test=self;stat=os.stat
        class Collector:
            def __init__(self,path,boot,close_gate):
                self.thread=type('Thread',(),{'ident':None})()
            def start(self):self.thread.ident=1;test.gate.append('collector')
            def stop(self):pass
            def status(self):return dict(ready=True,monotonic=test.clock.monotonic())
        def renew():
            self.gate.append('open');signal.getsignal(signal.SIGTERM)()
        def same_namespace(path,*a,**k):
            if str(path) in ('/proc/self/ns/net','/run/netns/'+runtime.nat.NS):return type('Stat',(),{'st_ino':7})()
            return stat(path,*a,**k)
        with contextlib.ExitStack() as patches:
            for target,name,value in (
                    (runtime,'DATABASE',self.path),(runtime,'time',self.clock),(runtime,'Collector',Collector),
                    (runtime,'boot',lambda:'boot'),(runtime,'lock',contextlib.nullcontext),
                    (runtime,'code_generation',lambda:{}),(runtime,'check_generation',lambda expected:None),
                    (runtime,'atomic',lambda path,value:self.published.append(value)),
                    (runtime,'saved',lambda:dict(revision=3,xml='<config/>')),(runtime,'drift',drift),
                    (runtime,'apply',apply or (lambda request,replay:self.fail('nothing asked for a replay'))),
                    (runtime,'close_gate',lambda:self.gate.append('close')),(runtime,'renew',renew),
                    (runtime.nat,'run',run),(runtime.nat,'PLATFORM_BINDINGS',Path(self.tmp.name)/'none'),
                    (runtime.os,'stat',same_namespace)):
                patches.enter_context(patch.object(target,name,value))
            runtime.serve()
        return self.gate

    def fault(self):
        journal=runtime.Journal(self.path,'boot')
        try:return journal.fault_reason()
        finally:journal.close()

    @staticmethod
    def once(error,value):
        """Fails with error the first time, then keeps answering value."""
        pending=[error]
        def call(*a,**k):
            if pending:raise pending.pop()
            return value
        return call

    def test_a_stalled_check_closes_the_gate_and_the_next_tick_reopens_it(self):
        self.assertEqual(self.serve(drift=self.once(STALL,None)),['close','collector','close','open','close'])
        self.assertIsNone(self.fault())
        self.assertTrue(any('timed out after 15 seconds' in (row['error'] or '') for row in self.published),self.published)

    def test_a_stalled_replay_is_replayed_again(self):
        reasons=['kernel ruleset differs from the applied generation']*2
        gate=self.serve(drift=lambda state:reasons.pop() if reasons else None,apply=self.once(STALL,{'applied':True}))
        self.assertEqual(gate,['close','collector','close','close','close','open','close'])
        self.assertIsNone(self.fault())

    def test_conntrack_accounting_is_retried_and_precedes_the_collector(self):
        for error in (STALL,runtime.NatError('sysctl: cannot stat /proc/sys/net/netfilter/nf_conntrack_acct')):
            with self.subTest(error=type(error).__name__):
                self.gate.clear();self.published.clear();answer=self.once(error,'');keys=[]
                def run(argv,text=None):
                    answer();keys.append(argv[-1]);return ''
                self.assertEqual(self.serve(run=run)[-4:],['close','collector','open','close'])
                self.assertEqual(keys,['net.netfilter.nf_conntrack_acct=1','net.netfilter.nf_conntrack_events=1'])
                self.assertIsNone(self.fault())
                self.assertTrue(self.published[0]['error'].startswith('Conntrack accounting unavailable: '))
                self.assertFalse(self.published[0]['collector_ready'])

    def test_a_fault_that_is_not_a_slow_command_is_still_journaled(self):
        with self.assertRaisesRegex(TypeError,'broken'):self.serve(drift=self.once(TypeError('broken'),None))
        self.assertEqual(self.fault(),'broken');self.assertEqual(self.gate,['close','collector','close'])


if __name__=='__main__':unittest.main()
