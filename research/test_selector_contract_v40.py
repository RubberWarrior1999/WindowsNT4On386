import unittest
from selector_contract_v40 import assess,CLASSES
class GateTests(unittest.TestCase):
    def setUp(self):
        self.identity=dict(project='local',image_sha256='a'*64,payload_sha256='b'*64,CPU='386',instrumentation_sha256='c'*64)
        self.e=dict(identity=self.identity,closure={n:dict(status='proved',artifact_sha256='d'*64) for n in CLASSES},tests={n:dict(passed=True,artifact_sha256='e'*64) for n in ['functional','exception','concurrency','stability','CPU_cost']},region_bytes=680)
    def test_claimed_proofs_without_verifier_do_not_certify(self):self.assertEqual(assess(self.identity,self.e)['certified_bytes'],0)
    def test_foreign_image_blocks(self):
        other=dict(self.identity,image_sha256='f'*64);self.assertFalse(assess(other,self.e,lambda *_:True)['eligible'])
    def test_unknown_read_blocks_even_known_graph_closed(self):
        self.e['unknown_read_states']=1;self.assertFalse(assess(self.identity,self.e,lambda *_:True)['eligible'])
    def test_failed_artifact_blocks(self):self.assertFalse(assess(self.identity,self.e,lambda *_:False)['eligible'])
    def test_active_consumer_blocks(self):
        self.e['active_consumers']=['other selector entry'];self.assertFalse(assess(self.identity,self.e,lambda *_:True)['eligible'])
    def test_UNKNOWN_not_proof(self):
        self.e['closure']['computed_reads']['status']='UNKNOWN';self.assertFalse(assess(self.identity,self.e,lambda *_:True)['eligible'])
if __name__=='__main__':unittest.main()
