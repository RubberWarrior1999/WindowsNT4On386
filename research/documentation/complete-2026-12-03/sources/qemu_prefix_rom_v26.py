"""Independent invisible 486 functional check of the exact private 67 ROM."""
import address_exception_lab_v26 as a
import headless_boot_v14 as h
import hashlib,json
root=a.m.ROOT;rom=next((a.m.BENCH/'am386-dx40/roms/machines').rglob('*.bin'));out=root/'reports/prefix-v26-address-qemu486'
original=h.subprocess.Popen
def start(args,**kwargs):
 # Reuse only the existing bounded QMP capture/cleanup implementation. Drop
 # both disk arguments entirely: this ROM lab has no disk or network device.
 clean=[];k=0
 while k<len(args):
  if args[k] in ['-drive','-boot']:k+=2;continue
  clean.append(args[k]);k+=1
 clean+=['-bios',str(rom),'-no-reboot','-no-shutdown']
 return original(clean,**kwargs)
if not out.exists():
 out.mkdir();h.subprocess.Popen=start;h.summary=a.m.summary;h.qemu(out,10)
r=json.loads((out/'result.json').read_text());assert r['benchmark_marker']=='0x26dbd00d',r['benchmark_marker'];assert r['completed_cases']==24
cs={(c['name'],c['variant']):c for c in r['cases']}
for name,*_ in a.m.CUSTOM_FAMILIES:
 assert cs[name,0]['events']==cs[name,1]['events'],name
 assert cs[name,0]['info_values'][1:4]==cs[name,1]['info_values'][1:4],name
vectors={name:sorted({e[0] for e in cs[name,0]['events'] if e[0]!=1}) for name in ['DS-limit-GP','SS-limit-SS','read-page-boundary','LOCK-inc-COW']}
assert vectors['read-page-boundary']==[14] and vectors['LOCK-inc-COW']==[14],vectors
(a.m.BENCH/'qemu-crosscheck.json').write_text(json.dumps(dict(old_new_comparisons_passed=True,engine='QEMU TCG 486',invisible=True,exact_ROM_sha256=hashlib.sha256(rom.read_bytes()).hexdigest(),cases=24,fault_vectors=vectors,old_new_full_contexts_equal=True,architectural_segment_limit_coverage_passed=vectors['DS-limit-GP']==[13] and vectors['SS-limit-SS']==[12],segment_limit_release_gate='BLOCKED: QEMU delivered neither limit fault in this test; 86Box delivered #GP for the SS-limit case. No architectural certification inferred.',hardware_timing_claim=False,limits='Independent protected-mode functional comparison, not Am386 or physical hardware timing. Segment-limit engine discrepancies remain explicit blockers for any associated transformation.'),indent=2)+'\n');print(vectors,flush=True)
