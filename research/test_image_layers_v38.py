import unittest
from image_layers_v38 import *
class Tests(unittest.TestCase):
    def fixture(self):
        i=Identity('local','module','a'*64,'386','b'*64,'c'*64,'d'*64,'run1','observed-process-interval',0x10000,32)
        return Layers('local',i,0x200,b'abc',b'abc',{'observation':'before selector'})
    def test_disk_loaded_effective_separation(self):
        x=self.fixture();x.transition(b'abc',b'xyz',writer_pc=0x1200,writer_bytes=b'\xf3\xa4',cpu_condition='compatible branch observed',sequence=1,source=0x1000,aborted=False,evidence='private trace')
        a=x.count(b'abc',attempts=1,retired=1,aborted=0,observed_phase='before-selector',attestation_evidence='a')
        b=x.count(b'xyz',attempts=7,retired=7,aborted=0,observed_phase='compatible',attestation_evidence='b');self.assertNotEqual(a,b);self.assertEqual(x.variants[b]['retired'],7);self.assertFalse(x.export()['integration_approved'])
    def test_project_and_CPU_separation(self):
        x=self.fixture()
        with self.assertRaises(ValueError):Layers('foreign',x.identity,0,b'abc',b'abc','trace')
        i=Identity(**dict(asdict(x.identity),cpu_profile='486'));y=Layers('local',i,0x200,b'abc',b'abc','trace')
        kw=dict(attempts=1,retired=1,aborted=0,observed_phase='native',attestation_evidence='a')
        self.assertNotEqual(x.count(b'abc',**kw),y.count(b'abc',**kw))
    def test_unknown_writer_and_fault_not_certificate(self):
        x=self.fixture();r=x.transition(b'abc',b'xbc',writer_pc=None,writer_bytes=b'',cpu_condition='unknown',sequence=1,source=None,aborted=True,evidence='partial trace');self.assertFalse(r['responsible_writer_observed'])
        with self.assertRaises(ValueError):x.count(b'abc',attempts=3,retired=2,aborted=0,observed_phase='unknown',attestation_evidence='a')
    def test_shared_consumer_blocks_retirement(self):
        self.assertFalse(selector_retirement([dict(id=1),dict(id=2)],{1},[])['shared_body_can_be_removed'])
        self.assertFalse(selector_retirement([dict(id=1)],{1},['code reads unresolved'])['shared_body_can_be_removed'])
        self.assertTrue(selector_retirement([dict(id=1)],{1},[])['shared_body_can_be_removed'])
        self.assertEqual(selector_retirement([dict(id=1)],{1},[])['certified_bytes_recoverable'],0)
if __name__=='__main__':unittest.main()
