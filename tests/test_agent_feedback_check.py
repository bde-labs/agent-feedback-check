import base64
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest
from urllib.parse import quote

from agent_feedback_check.cli import validate
from agent_feedback_check.schema import Invalid

ROOT = Path(__file__).resolve().parent.parent
CLEAN = json.loads((ROOT / 'samples/clean.json').read_text())
ADDR = lambda n: '0x' + format(n, '040x')

def run(bundle):
    return validate(json.dumps(bundle))

def messages(findings):
    return ' '.join(f[3] for f in findings)

def row(index=1, value=1, decimals=0, **kw):
    return dict(agent_id=1, client=ADDR(3), index=index, value=value, value_decimals=decimals, **kw)

def summary(count=0, value=0, decimals=0, **kw):
    return dict(agent_id=1, clients=[ADDR(3)], count=count, summary_value=value, summary_decimals=decimals, **kw)

def cli(*args):
    return subprocess.run([sys.executable, '-B', '-m', 'agent_feedback_check', *args], cwd=ROOT, capture_output=True, text=True)

class Checks(unittest.TestCase):
    def setUp(self):
        self.b = copy.deepcopy(CLEAN)
        self.a = self.b['agents'][0]
        self.r = self.a['registration']

    def test_registration_type_and_fields(self):
        self.r.update(type='wrong', name='', description=None, image=0, services=[{'name':'', 'endpoint':'', 'version':3}])
        f = run(self.b)
        self.assertGreaterEqual(sum(x[2] == 'error' for x in f), 4)
        self.assertGreaterEqual(sum(x[2] == 'warn' for x in f), 3)

    def test_agent_registry_format(self):
        for registry, valid in [('eip155:1:'+ADDR(1), True), ('eip155:01:'+ADDR(1), False), ('eip155:1:'+ADDR(1)[:-1], False)]:
            self.r['registrations'][0]['agentRegistry'] = registry
            self.assertEqual('invalid registration entry' not in messages(run(self.b)), valid)

    def test_registration_mismatched_agent_id_errors(self):
        self.r['registrations'][0]['agentId'] = 2
        self.assertIn('agent id differs', messages(run(self.b)))

    def test_base64_data_uri_decodes_and_plain_json_warns(self):
        text = json.dumps(self.r)
        self.a['agent_uri'] = 'data:application/json;base64,' + base64.b64encode(text.encode()).decode()
        self.assertEqual(run(self.b), [])
        self.a['agent_uri'] = 'data:application/json,' + quote(text)
        self.assertIn('SHOULD use base64', messages(run(self.b)))

    def test_well_known_match_and_same_domain_info(self):
        self.r['services'] = [{'name':'x','endpoint':'https://example.org/x','version':'1'}, {'name':'y','endpoint':'https://other.example/x','version':'1'}]
        self.a['well_known'] = {'OTHER.EXAMPLE': {'registrations': self.r['registrations']}}
        f = run(self.b)
        self.assertIn('not needed', messages(f))
        self.assertEqual(sum(x[1] == 'well-known-match' for x in f), 1)

    def test_decimals_and_abs_bounds(self):
        self.b['feedback'] = [row(value=10**38)]
        self.assertEqual(run(self.b), [])
        self.b['feedback'] = [row(value=10**38+1, decimals=19)]
        self.assertEqual(sum(x[2] == 'error' for x in run(self.b)), 2)
        # Both quoted and JSON integer forms must reach the feedback check.
        huge = '9' * 5000
        for value in (huge, '-' + huge):
            self.b['feedback'] = [row(value=value)]
            text = json.dumps(self.b)
            for encoded in (text, text.replace('"' + value + '"', value)):
                self.assertIn('value out of range', messages(validate(encoded)))

    def test_index_gaps_and_self_feedback(self):
        self.b['feedback'] = [row(2), row(1), row(4), row(4), dict(row(1), client=ADDR(2))]
        m = messages(run(self.b))
        self.assertIn('missing indexes 3..3', m)
        self.assertIn('duplicate index', m)
        self.assertIn('self feedback', m)

    def test_reserved_agent_wallet_key(self):
        self.a['metadata_keys'] = ['agentWallet']
        self.assertIn('reserved', messages(run(self.b)))

    def test_summary_vectors(self):
        vectors = [([(87,0),(9977,2)], (2,93,0)), ([(87,0),(9977,2),(5,2)], (3,6227,2)), ([(-32,1),(-33,1)], (2,-32,1)), ([(560,0),(1,1)], (2,280,0)), ([(1,0),(1,0),(0,0)], (3,0,0))]
        for values, expected in vectors:
            self.b['feedback'] = [row(i, v, d) for i, (v,d) in enumerate(values, 1)] + [row(len(values)+1, 99, revoked=True)]
            self.b['stated_summaries'] = [summary(*expected)]
            self.assertFalse(any(x[2] == 'error' for x in run(self.b)))

    def test_summary_int128_wrap_errors(self):
        self.b['feedback'] = [row(1,10**38,0),row(2,0,18),row(3,0,18)]
        self.b['stated_summaries'] = [summary(3,-886533759346574857640019685980940971,18)]
        m = messages(run(self.b))
        self.assertIn('33333333333333333333333333333333333333333333333333333333', m)
        self.assertIn('-886533759346574857640019685980940971', m)

    def test_empty_clients_errors(self):
        self.b['stated_summaries'] = [dict(summary(), clients=[])]
        self.assertIn('clients must be non-empty', messages(run(self.b)))

    def test_float_value_exit_2(self):
        self.b['feedback'] = [row(value=1.0)]
        with self.assertRaises(Invalid): run(self.b)
        self.assertEqual(cli('samples/invalid.json').returncode, 2)

    def test_cli_clean_sample_exit_0(self):
        result = cli('samples/clean.json')
        self.assertEqual((result.returncode, result.stdout), (0, ''))

    def test_cli_bad_sample_exit_1(self):
        self.assertEqual(cli('samples/bad.json').returncode, 1)

    def test_cli_invalid_sample_and_missing_options_exit_2(self):
        for args in [('samples/invalid.json',), (), ('--flag',), ('samples/clean.json','extra'), ('samples/missing.json',)]:
            result = cli(*args)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(len(result.stderr.splitlines()), 1)

    def test_envelope_fail_closed_exit_2(self):
        texts = ['{', '{"a":1,"a":2}', 'NaN', 'Infinity', '-Infinity']
        mutations = []
        for change in (lambda b:b.update(extra=1), lambda b:b.pop('chain'), lambda b:b.update(chain='eip155:01'), lambda b:b.update(identity_registry='0x1'), lambda b:b['agents'].append(copy.deepcopy(b['agents'][0])), lambda b:b['agents'][0].update(well_known={'X':{},'x':{}}), lambda b:b['agents'][0].update(agent_id=True)):
            b=copy.deepcopy(CLEAN); change(b); mutations.append(json.dumps(b))
        for value in ['-0','01']:
            b=copy.deepcopy(CLEAN); b['feedback']=[row(value=value)]; mutations.append(json.dumps(b))
        b=copy.deepcopy(CLEAN); b['feedback']=[row(decimals='1')]; mutations.append(json.dumps(b))
        for text in texts + mutations:
            with self.subTest(text=text), self.assertRaises(Invalid): validate(text)

    def test_data_uri_mismatch_and_unsupported_errors(self):
        self.r['extension'] = True
        decoded = dict(self.r, extension=1)
        self.a['agent_uri'] = 'data:application/json;base64,'+base64.b64encode(json.dumps(decoded).encode()).decode()
        self.assertIn('differ', messages(run(self.b)))
        for uri in ['data:application/json;base64,!', 'data:application/json,%7B', 'data:application/json,%5B%5D', 'data:text/plain,hi']:
            self.a['agent_uri']=uri
            self.assertTrue(any(x[2]=='error' for x in run(self.b)))
        self.a['agent_uri']='https://example.org/a'; self.a['registration']=None
        self.assertIn('registration must be an object', messages(run(self.b)))
        self.a['registration']=self.r
        for trust in [None, []]:
            self.r['supportedTrust']=trust
            self.assertIn('discovery only', messages(run(self.b)))
        del self.r['supportedTrust']
        self.assertIn('discovery only', messages(run(self.b)))

    def test_well_known_missing_or_mismatched_warns_and_bad_url_safe(self):
        self.r['services'] = [dict(name='x',endpoint='https://other.example/x',version='1'),dict(name='y',endpoint='https://silent.example',version='1'),dict(name='z',endpoint='https://[bad',version='1')]
        self.a['well_known']={'other.example':{}}
        self.assertIn('registrations missing', messages(run(self.b)))
        self.a['well_known']['other.example']={'registrations':[{'agentId':2,'agentRegistry':'eip155:1:'+ADDR(1)}]}
        f=run(self.b)
        self.assertIn('no matching registration', messages(f))
        self.assertEqual(sum(x[1]=='well-known-match' for x in f), 1)

    def test_summary_count_zero_mixed_warnings_duplicates_and_mismatch(self):
        self.b['stated_summaries']=[summary()]
        self.assertEqual(run(self.b), [])
        self.b['feedback']=[row(1,1,0,tag1='a'),row(2,10,1,tag1='b'),row(3,1,19,revoked=True)]
        self.b['stated_summaries']=[dict(summary(4,1,0),clients=[ADDR(3),ADDR(3)]), dict(summary(),agent_id=2), summary(1,99,0)]
        m=messages(run(self.b))
        for text in ['duplicate clients','mixed value decimals','mixed tag1','unknown agent','differs from recomputed','value decimals out of range']:
            self.assertIn(text,m)
        self.assertNotIn('summary[0]: stated',m)
        huge = '9' * 5000
        self.b['feedback'] = [row(index=huge, value=huge)]
        self.b['stated_summaries'] = [summary(huge, huge, 0)]
        m = messages(run(self.b))
        for text in ['missing indexes', 'value out of range', 'int128 wrap', 'differs from recomputed']:
            self.assertIn(text, m)

if __name__ == '__main__':
    unittest.main()
