"""The session journal's event history is bounded; what a restart reconciles against is not touched."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'opt'))
import ffn_session_events as events
from ffn_session_events import decode, EventError, Journal
from test_session_events import message


class RetentionTests(unittest.TestCase):
    """The journal is in RAM: its event history ends at EVENT_LIMIT, and nothing else is dropped."""

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.journal=Journal(Path(self.tmp.name)/'sessions.db','boot');self.addCleanup(self.journal.close)
        self.journal.register({1:dict(logging=dict(start=False,end=True)),2:dict(logging=dict(start=True,end=True))})
        self.row=decode(message('little',label=3),'little')[0]
        for name,value in (('EVENT_LIMIT',50),('EVENT_TRIM',20)):
            p=patch.object(events,name,value);p.start();self.addCleanup(p.stop)

    def ids(self):return [json.loads(r[0])['id'] for r in self.journal.db.execute('SELECT data FROM events ORDER BY id')]
    def count(self,table):return self.journal.db.execute('SELECT count(*) FROM '+table).fetchone()[0]
    def sessions(self,first,number):
        """One batch in which `number` sessions start and end, each leaving one event."""
        rows=[dict(self.row,id=first+n) for n in range(number)]
        self.journal.record_batch([dict(r,event='start') for r in rows]+[dict(r,event='end') for r in rows])

    def test_the_newest_events_are_kept_in_order(self):
        for batch in range(40):
            self.sessions(batch*10,10)
            self.assertLessEqual(self.count('events'),50)
        self.assertEqual(self.ids(),list(range(350,400)))
        self.assertEqual([r['id'] for r in self.journal.recent(3)],[399,398,397])
        # The first id kept says how many this boot has dropped.
        self.assertEqual(self.journal.db.execute('SELECT min(id)-1 FROM events').fetchone()[0],350)

    def test_the_file_stops_growing_at_the_limit(self):
        pages=lambda:self.journal.db.execute('PRAGMA page_count').fetchone()[0]
        for batch in range(20):self.sessions(batch*10,10)
        full=pages()
        for batch in range(20,120):self.sessions(batch*10,10)
        self.assertLessEqual(pages(),full+4)

    def test_live_sessions_and_rule_generations_are_never_dropped(self):
        # A rule row still named by a live conntrack is what lets a restart reconcile it:
        # without it the collector faults and transit stays closed.
        self.journal.record_batch([dict(self.row,id=9000+n,event='start') for n in range(80)])
        for batch in range(20):self.sessions(batch*10,10)
        self.assertEqual((self.count('sessions'),self.count('rules')),(80,2))
        live=[dict(self.row,id=9000+n) for n in range(80)]
        self.assertEqual(self.journal.reconcile(live,[],'collector-restart'),80)

    def test_an_oversized_journal_shrinks_a_bounded_step_at_a_time(self):
        with patch.object(events,'EVENT_LIMIT',10**6):
            for batch in range(20):self.sessions(batch*10,10)
        self.assertEqual(self.count('events'),200)
        seen=[]
        while self.count('events')>50:
            self.journal.record_batch([dict(self.row,id=5000,event='update')]);seen.append(self.count('events'))
            self.assertLess(len(seen),20)
        self.assertEqual(seen,[180,160,140,120,100,80,60,50])
        self.assertEqual(self.ids(),list(range(150,200)))

    def test_a_reconciliation_that_adds_many_events_ends_at_the_limit(self):
        self.journal.record_batch([dict(self.row,id=n,event='start') for n in range(200)])
        self.journal.reconcile([],[],'Session event gap: test')
        self.assertEqual(self.count('events'),50)
        self.assertEqual({r['event'] for r in self.journal.recent()},{'interrupted'})
        self.journal.record_batch([dict(self.row,id=n,event='start') for n in range(200)]);self.journal.boot='next-boot'
        self.journal.recover_boot()
        self.assertEqual((self.count('events'),self.count('sessions')),(50,0))

    def test_a_failed_batch_drops_nothing(self):
        for batch in range(5):self.sessions(batch*10,10)
        before=self.ids()
        with self.assertRaises(EventError):
            self.journal.record_batch([dict(self.row,id=700,event='start'),dict(self.row,id=700,event='end'),dict(self.row,id=701,token=999)])
        self.assertEqual(self.ids(),before)


if __name__=='__main__':unittest.main()
