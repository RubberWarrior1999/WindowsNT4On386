"""Permanent regressions of abstract contracts; no NT exception claims."""
import unittest
from atomic_ras_v42 import *

class Contracts(unittest.TestCase):
    def test_smt_results(self):
        r=json.loads((OUT/'proofs.json').read_text())['rows']
        expected={'inc_with_live_CF_rejected','generic_cas_to_xchg_rejected','cx8_ignore_high_rejected','restart_from_modified_input_rejected'}
        for q in r:self.assertEqual(q['result'],'sat' if q['name'] in expected else 'unsat',q['name'])
    def test_bounded_interleavings(self):
        r=json.loads((OUT/'interleavings.json').read_text())
        self.assertEqual(r['checked_with_restart'],80)
        self.assertTrue(all(q['linearizable'] for q in r['restart_rows']))
        self.assertGreater(r['without_restart_failures'],0)
    def test_split_64_is_torn(self):
        low=high=0;low=1;observed=(low,high);high=1
        self.assertNotIn(observed,[(0,0),(1,1)])
    def test_commit_end_excluded(self):
        start,end=0x1000,0x1008
        restart=lambda pc:start<pc<end
        self.assertFalse(restart(start));self.assertTrue(restart(end-1));self.assertFalse(restart(end))
    def test_cow_resume_must_reload(self):
        memory=0;stale=memory+1;memory=5
        self.assertEqual(stale,1);self.assertEqual(memory+1,6)
        self.assertNotEqual(stale,memory+1)
    def test_failed_cas_write_intent(self):
        # Contract model: a mismatch is still a write access, not a read-only operation.
        access=lambda writable,write:'AV_WRITE' if write and not writable else 'OK'
        self.assertEqual(access(False,True),'AV_WRITE')
        self.assertEqual(access(False,False),'OK')
    def test_aba(self):
        memory='A';expected=memory;memory='B';memory='A'
        self.assertEqual(expected,memory) # Value CAS cannot detect the intervening replacement.
    def test_external_nonparticipant(self):
        memory=0;hidden_lock=True;old=memory;memory=5
        self.assertTrue(hidden_lock);self.assertEqual(old+1,1);self.assertNotEqual(old+1,memory+1)
    def test_no_promotion(self):
        r=json.loads((OUT/'current-user-sites.json').read_text())
        self.assertEqual(r['promoted_sites'],0)
        self.assertTrue(all(not q['integration_eligible'] for q in r['sites']))
    def test_templates_remain_experimental(self):
        r=json.loads((OUT/'ras-templates.json').read_text())
        self.assertTrue(all(q['result']=='unsat' for q in r['proofs']))
        for q in r['rows']:
            self.assertFalse(q['installed']);self.assertFalse(q['executable_without_RAS_is_atomic'])
            self.assertEqual(q['instructions'][-1]['pc'],q['commit_pc'])
            self.assertGreater(q['end'],q['commit_pc'])

if __name__=='__main__':unittest.main()
