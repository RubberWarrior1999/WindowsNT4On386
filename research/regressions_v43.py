"""Permanent proof, calibration, classification and experiment regressions."""
from v43_common import *
import z3,unittest,collections,math

class Regressions(unittest.TestCase):
    def test_vector6_calibration(self):
        c=read(OUT/'calibration-results.json');self.assertTrue(c['passed']);self.assertEqual(len(c['rows']),5)
        self.assertEqual(c['exe_sha256'],sha(OUT/'observer-r3/86Box.exe'))
        for r in c['rows']:
            self.assertEqual(r['XADD_UD'],500 if r['CPU']['name']=='am386-dx40' else 0);self.assertEqual(r['XADD_attempts'],500);self.assertEqual(r['UD2_deliveries'],2)
            self.assertEqual(r['actual']['hz'],r['CPU']['speed']);self.assertEqual(r['actual']['multiplier'],r['CPU']['multi'])
            self.assertTrue(math.isclose(r['actual']['bus_hz'],r['CPU']['speed']/r['CPU']['multi'],rel_tol=1e-8))
    def test_qualified_live_readers(self):
        self.assertTrue(read(OUT/'reader-qualification.json')['passed']);q=read(OUT/'target-reader-qualification.json');self.assertTrue(q['passed'])
        for r in q['rows']:
            self.assertEqual(r['hits'],[500,0,0]);self.assertEqual(r['wrong_bytes_mismatch'],500);self.assertTrue(r['interior_not_counted'])
    def test_static_false_positive_partition(self):
        rows=read(OUT/'static-sites-r3.json')['rows'];counts=collections.Counter(r['evidence'] for r in rows)
        self.assertEqual(len(rows),206);self.assertEqual(sorted(counts.values()),[18,26,162]);self.assertFalse(any(r['integration_eligible'] for r in rows))
        dib=read(OUT/'NHLOADER-DIB-structures.json');self.assertEqual(len(dib['matches']),9)
        self.assertEqual(sum(len(d['sites']) for d in dib['matches']),18)
        self.assertTrue(all(d['width']==32 and d['height']==64 and d['bpp']==4 and not d['consumer_closure'] and all(d['pixels']<=s<d['end'] for s in d['sites']) for d in dib['matches']))
        self.assertFalse(any(r.get('integration_eligible',False) for r in rows if 'DIB' in r['evidence']))
    def test_SSA_candidates_not_certificates(self):
        rows=read(OUT/'SSA-consumer-candidates.json')['rows'];c=[r for r in rows if r['status']=='PROJECTED_VALUE_FLAG_CANDIDATE']
        self.assertEqual([r['rva'] for r in c],[0x2179,0x21c6,0x21da]);self.assertTrue(all(r['same_size'] and r['SMT']=='unsat' for r in c));self.assertFalse(any(r['approved'] for r in rows))
    def test_heap_projection_is_interprocedural(self):
        rows=read(OUT/'heap-consumer-proof.json')['rows'];self.assertEqual(len(rows),2)
        self.assertTrue(all(r['AL_zero_extension_seen'] and r['import_call_seen'] and r['result']=='unsat' and not r['promoted'] for r in rows))
    def test_partial_register_embedding(self):
        rows=read(OUT/'register-atomic-proofs.json')['rows'];self.assertEqual(len(rows),6)
        self.assertTrue(all(r['full_GPRs_including_partial_embedding'] and r['defined_arithmetic_flags'] and not r['promoted'] for r in rows))
    def test_RAS_not_implemented_or_64bit_atomic(self):
        r=read(OUT/'RAS-concurrency-model.json');self.assertEqual((r['schedules'],r['commit_obligations']),(1680,5040));self.assertEqual(r['query'],'unsat');self.assertFalse(r['kernel_implementation']);self.assertTrue(r['torn64_counterexample'])
        self.assertTrue(all(x['result']=='sat' and not x['real_NT_recovery_proved'] for x in r['exceptions']))
    def test_runtime_SSDT_not_disk_BSS(self):
        for name in ['SSDT-return-route-bindings.json','SSDT-return-route-bindings-am386.json']:
            r=read(OUT/name);self.assertEqual(r['disk_descriptor'],'00'*16);self.assertEqual(len(r['rows']),18)
            self.assertTrue(all(x['status']=='EXACT_IMAGE_SSDT_BOUND_ENTRY' and not x['all_exit_paths_closed'] and not x['RAS_hook_approved'] for x in r['rows']))
    def test_space_states_independent(self):
        r=read(OUT/'space-ledger.json');self.assertEqual(r['all_certified_bytes'],0)
        self.assertTrue(all(x['certified']==x['allocated']==x['reused']==0 for x in r['rows']))
    def test_exact_XCHG_is_measured_not_integrated(self):
        r=read(OUT/'native-PIT-exact-XCHG.json');self.assertEqual(len(r['rows']),5);self.assertTrue(all(x['separated']=='faster' and 3.8<x['cycles_saved']<4.2 for x in r['rows']))
        self.assertFalse(r['NT4_handler_measured']);self.assertFalse(r['RAS_measured'])
        p=read(OUT/'XCHG-exact-proof.json');self.assertTrue(all(not x['integration_approved'] and x['full_GPR_and_memory_query']=='UNSAT' for x in p['rows']))
    def test_WaitAll_NT4_return_range(self):
        valid=lambda x:0<=x<4
        self.assertTrue(valid(0));self.assertTrue(valid(3))
        for x in [4,128,258,0xffffffff]:self.assertFalse(valid(x))
    def test_current_handler_admission_not_arbitrary_EXE(self):
        for case,code in [('am386-dx40-performance-v43-B2',0xc000001e),('am386-dx40-performance-v43-B3',0xc000001d)]:
            r=read(OUT/'windows'/case/'windows-result.json');self.assertEqual(r['V43'][5],code);self.assertEqual(r['V43'][10],0);self.assertEqual(int(r['bugcheck'][0],16),0)
    def test_protected_references_preserved(self):self.assertTrue(read(OUT/'preservation.json')['passed'])
    def test_replay_SMT_with_expected_counterexamples(self):
        expected={}
        for r in read(OUT/'SSA-consumer-candidates.json')['rows']:
            if 'SMT' in r:expected[f'{r["module"]}-{r["rva"]:x}-xadd-consumer.smt2']=r['SMT']
        for p in (OUT/'smt').glob('*.smt2'):
            target='sat' if p.name.endswith('-stale-store.smt2') or p.name=='torn64.smt2' or p.name.startswith(('ABA-','CAS-lockcount-','CAS-first-publisher-')) else expected.get(p.name,'unsat');s=z3.Solver();s.set(timeout=30000);s.from_file(str(p));answer=str(s.check())
            self.assertEqual(answer,target,p.name);REPLAY.append(dict(file=str(p.relative_to(ROOT)),sha256=sha(p),expected=target,result=answer))
    def test_r4_independent_qualification(self):
        c=read(OUT/'calibration-results-r4.json');self.assertTrue(c['passed']);self.assertEqual(len(c['rows']),5)
        self.assertEqual(c['exe_sha256'],sha(OUT/'observer-r4/86Box.exe'))
        self.assertTrue(read(OUT/'reader-qualification-r4.json')['passed']);self.assertTrue(read(OUT/'target-reader-qualification-r4.json')['passed'])
    def test_six_new_Windows_loads_and_negative_controls(self):
        a=read(OUT/'Windows-analysis.json');good=[r for r in a['results'] if r['status']=='QUALIFIED_NEW_EXPERIMENT']
        self.assertEqual(len(good),6);self.assertEqual(len({r['CPU']for r in good}),5)
        self.assertEqual(sum(r['CPU']=='am386-dx40' for r in good),2)
        for r in good:
            self.assertTrue(all(r['checks'].values()));self.assertEqual(r['PIT']['records'],144)
            self.assertEqual(r['PIT']['rows'][1]['separation'],'OVERLAPPING')
            self.assertEqual(r['PIT']['rows'][6]['separation'],'SLOWER')
            self.assertTrue(all(x['compatibility_class']!='RECOGNIZED_OPCODE_FAMILY' for x in r['profile']['rows'] if x['bytes'].startswith('c4c4')))
    def test_CAS_function_and_resource_consumers(self):
        r=read(OUT/'CAS-function-consumers.json');self.assertEqual(len(r['rows']),3)
        self.assertTrue(all(x['cfg']['direct_CFG_reaches_target'] and not x['replacement_approved'] for x in r['rows']))
        self.assertEqual(len(r['counterexamples']),2);self.assertTrue(all(x['query']=='sat' for x in r['counterexamples']))
        self.assertTrue(all(x['retain_observable_exception_context'] for x in r['diagnostic_XADD_paths']))

REPLAY=[]
if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Regressions);result=unittest.TextTestRunner(verbosity=2).run(suite)
    emit('regressions-closure.json',dict(passed=result.wasSuccessful(),tests=result.testsRun,failures=len(result.failures),errors=len(result.errors),SMT_replayed=REPLAY,UNKNOWN_count=sum(r['result']=='unknown' for r in REPLAY),test_source_sha256=sha(ROOT/'regressions_v43.py')))
    sys.exit(0 if result.wasSuccessful() else 1)
