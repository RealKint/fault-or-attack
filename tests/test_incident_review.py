"""A review is a frozen observation window, independent of operator actions."""
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import urlopen
from unittest.mock import patch

from fault_or_attack.admin.server import build, make_handler
from fault_or_attack.config import Config
from fault_or_attack.detector import Verdict
from test_console_pilot import recorded


def alarm_recording(states):
    header = "tick,sensor,pump_cmd,pump_feedback,outflow,power_ok,packets,new_devices,unknown_writes,equipment_tag,alarm_code,alarm_state,source_alarm\n"
    return recorded(header + "".join(
        f"{i+400},{50-i*2},0,0,2,1,10,0,0,P01,LOW,{state},Test alarm\n"
        for i,state in enumerate(states)))


class ReviewTests(unittest.TestCase):
    def test_review_and_monitor_share_rule_provenance(self):
        e = recorded("tick,sensor,packets\n1000,45,12\n1001,43,11\n")
        e.step()
        review = e.review(e.log.get(1).review_id)
        trace = review['samples'][0]['rules']
        self.assertTrue(trace)
        self.assertEqual(trace[0]['rule'], 'input_coverage')
        self.assertEqual(trace[0]['from_tick'], 1000)
        self.assertEqual(trace, e.case_report()['rules'])
        self.assertEqual(trace, e.state()['rules'])
        e = build(Config())
        e.start_demo('fault')
        for _ in range(60): e.step()
        self.assertTrue(any(r['rule']=='mass_balance' and 'sensor_b' in r['inputs']
                            for s in e.review(e.log.get(1).review_id)['samples'] for r in s['rules']))
        e.reset_plant()
        self.assertEqual(e.state()['rules'], [])

    def test_a_later_change_cannot_be_the_first_clue_to_an_earlier_alarm(self):
        e = recorded("tick,sensor,pump_cmd,pump_feedback,new_devices,source_alarm\n"
                     "0,50,1,1,0,Investigate\n1,51,1,1,1,\n")
        while e.step(): pass
        d = e.review(next(i['id'] for i in e.review_index() if i['label']=='SOURCE'))
        self.assertIsNone(d['first_observed'])
        self.assertEqual(d['first_source_alarm'],1)

    def test_maintenance_is_context(self):
        e = recorded("tick,sensor,pump_cmd,pump_feedback,work_order,bypass,source_alarm\n"
                     "0,50,1,1,,,Investigate\n1,51,1,1,0,0,\n2,52,1,1,1,1,\n")
        while e.step(): pass
        d = e.review(e.review_index()[-1]['id'])
        self.assertEqual([s['work_context'] for s in d['samples']],
                         ['No permit data','No work order recorded','Open work order'])
        self.assertIn('Overfill trip bypass on', [x['text'] for x in d['events']])

    def test_case_export_matches_review(self):
        e = build(Config())
        e.start_demo('attack')
        for _ in range(19): e.step()
        rid = e.log.get(1).review_id
        e.log.add_note(1, 'Test', 'Run 1 at 18 s · motor status unverified')
        d = json.loads(json.dumps(e.review(rid), allow_nan=False))
        self.assertEqual(d['incident']['history'][-1]['who'], 'Test')
        self.assertEqual(d['samples'][-1]['sensor'],e.state()['plant']['sensor'])
        self.assertNotIn('action',d['samples'][-1]['findings'][0])
        self.assertNotIn('playbook',d['incident'])
        self.assertEqual(d['first_observed'],16)
        self.assertEqual(d['first_finding'],16)
        self.assertIsNone(d['first_source_alarm'])
        self.assertEqual(d['samples'][15]['rules'][0]['inputs'],['unknown_writes'])

    def test_window_eviction_and_recurrence(self):
        e = build(Config())
        v = Verdict(0, 'FAULT', 'Leak', 'Unexplained loss')
        with patch.object(e.detector,'observe',side_effect=[v]+[None]*31+[v]):
            for _ in range(33): e.step()
        self.assertEqual([i['incident_id'] for i in e.review_index()], [1,1])
        self.assertEqual([i['anchor'] for i in e.review_index()], [33,1])
        with patch('fault_or_attack.admin.review.LIMIT', 2):
            old = e.review_index()[-1]['id']
            e.reset_plant()
            with patch.object(e.detector,'observe',return_value=v): e.step()
            with self.assertRaises(KeyError): e.review(old)
            self.assertEqual(len(e.review_index()), 2)

    def test_review_survives_reset_and_trend_expiry(self):
        e = build(Config())
        e.start_demo('attack')
        for _ in range(20):
            e.step()
        rid = e.log.get(1).review_id
        snapshot = e.review(rid)
        self.assertEqual(snapshot['coverage']['state'], 'collecting')
        e.reset_plant()
        for _ in range(601):
            e.step()
        review = e.review(rid)
        self.assertEqual(len(review['samples']), 20)
        self.assertEqual(review['coverage']['state'], 'partial')
        self.assertEqual(review['samples'][15]['unknown_writes'], 1)
        self.assertEqual(review['samples'][15]['plant_t'],15)
        self.assertEqual(review['samples'][15]['t'],16)
        self.assertFalse(any('real' in s for s in review['samples']))
        self.assertNotIn('simulation_truth',json.dumps(review))
        self.assertEqual(e.log.get(1).status,'new')

    def test_same_sample_tie(self):
        e = build(Config())
        e.start_drill("command","permanent",150,True)
        for _ in range(212):
            e.step()
        d = e.review(e.log.get(1).review_id)
        self.assertEqual(len(d['samples']),181)
        self.assertEqual(d['coverage']['state'],'complete')
        self.assertEqual(d['anchor'],151)
        self.assertEqual(d['samples'][0]['t'],31)
        tied = [x for x in d['events'] if x['t']==151]
        self.assertTrue({'device','write','finding'} <= {x['kind'] for x in tied})
        self.assertNotIn('drill',d['incident'])
        self.assertNotIn('fault_active',json.dumps(d))

    def test_source_alarm_without_verdict(self):
        e = alarm_recording(['active'])
        e.step()
        self.assertFalse(e.log.items)
        rid = e.review_index()[0]['id']
        d = e.review(rid)
        self.assertIsNone(d['incident'])
        self.assertEqual(d['samples'][0]['findings'],[])
        self.assertEqual(d['samples'][0]['metadata']['alarm_code'],'LOW')
        self.assertNotIn('private.csv',json.dumps(d))
        self.assertEqual(e.alarms,0)

    def test_repeated_alarm_is_one_episode(self):
        e = alarm_recording(['active','active','active','clear','active'])
        while e.step(): pass
        items = e.review_index()
        self.assertEqual(len(items),2)
        self.assertEqual([i['count'] for i in items],[1,3])
        self.assertEqual(items[-1]['last'],3)
        self.assertEqual(e.review(items[-1]['id'])['coverage']['state'],'partial')

    def test_secondary_finding_keeps_its_case(self):
        e=build(Config())
        v=Verdict(0,'ATTACK','Command injection','outside write',also=Verdict(0,'FAULT','Leak','balance'))
        with patch.object(e.detector,'observe',return_value=v):
            e.step()
        self.assertEqual(len(e.review_index()),2)
        self.assertEqual(len(e.state()['current_findings']),2)
        self.assertEqual(e.review(e.log.get(2).review_id)['incident']['label'],'FAULT')

    def test_review_is_read_only(self):
        e=build(Config())
        e.start_demo('attack')
        for _ in range(18): e.step()
        rid=e.log.get(1).review_id
        before=(e.clock,e.alarms,e.log.version)
        d=e.review(rid)
        d['samples'][0]['sensor']=999
        self.assertNotEqual(e.review(rid)['samples'][0]['sensor'],999)
        self.assertEqual(before,(e.clock,e.alarms,e.log.version))
        with self.assertRaises(KeyError): build(Config()).review(rid)

    def test_access(self):
        e=alarm_recording(['active'])
        e.step()
        for password in ('pw',None):
            http=ThreadingHTTPServer(('127.0.0.1',0),make_handler(e,password))
            threading.Thread(target=http.serve_forever,daemon=True).start()
            try:
                base='http://127.0.0.1:%s/api/reviews'%http.server_port
                if password:
                    with self.assertRaises(HTTPError) as err: urlopen(base)
                    self.assertEqual(err.exception.code,401)
                    err.exception.close()
                else:
                    with urlopen(base) as f: rid=json.load(f)['items'][0]['id']
                    with urlopen(base+'/'+rid) as f: self.assertEqual(json.load(f)['id'],rid)
                    with self.assertRaises(HTTPError) as err: urlopen(base+'/invalid')
                    self.assertEqual(err.exception.code,404)
                    err.exception.close()
            finally:
                http.shutdown()
                http.server_close()
