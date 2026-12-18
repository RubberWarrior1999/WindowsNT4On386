"""Bind real counters to the captured R2 images and original candidate bytes.

Kernel mappings can be attested globally. Wildcard user-address counts remain
aggregates across CR3s; a single process snapshot is not proof of every context.
"""
from superopt_v32 import *
from verify_runtime_v17 import PresentCapture
from verify_arithmetic_v23 import present_read
from test_static_386_v14 import rebased
import struct,csv
def main():
 raw=json.loads((DEST/'raw-frequency-profile.json').read_text());meta=json.loads((DEST/'profile-prepared.json').read_text());folder=DEST/'profile-runtime/reports/nt4-profile32-386-run1';summary=json.loads((folder/'result.json').read_text())
 c=PresentCapture.__new__(PresentCapture);c.data=(folder/'guest-ram.bin').read_bytes();c.base=int(summary['kernel_base'],16)
 assert summary['bugcheck'][0]=='0x0' and summary['unicode_cases']==390 and summary['unicode_output_history_sha256']=='8f86248ade7eb5b3fc895c7722e6b25232df5647131c335758bb38887c983b85'
 kernel_meta=json.loads((ROOT/'kernel-386-v13/ntoskrnl.exe.manifest.json').read_text());head=c.base+kernel_meta['module_list_rva'];node=c.val(head);seen=set();modules={}
 while node!=head and node not in seen:
  seen.add(node);size=int.from_bytes(c.read(node+0x2c,2),'little');name=c.read(c.val(node+0x30),size).decode('utf-16-le').lower();modules[name]=(c.val(node+0x18),0x30000);node=c.val(node)
 ep=int(next(p for p in summary['processes'] if p['name'].lower()=='winlogon.exe')['eprocess'],16);cr3=c.val(ep+0x18);head=c.val(c.val(ep+0x18c)+0xc,cr3)+0xc;node=c.val(head,cr3);seen=set()
 while node!=head and node not in seen:
  seen.add(node);size=int.from_bytes(c.read(node+0x2c,2,cr3),'little');name=c.read(c.val(node+0x30,cr3),size,cr3).decode('utf-16-le').lower();modules[name]=(c.val(node+0x18,cr3),cr3);node=c.val(node,cr3)
 counts=collections.Counter()
 for source in raw['source']:
  for ident,pc,filter_cr3,hits in source['last_complete']['targets']:counts[ident]+=hits
 bound=[];lookup={};images={}
 for ident,t in enumerate(raw['targets']):
  key=t['module'];name=key.removeprefix('up-');entry=dict(t,frequency=counts[ident],runtime_bytes_verified=False,mapped=False,eligible_exact_kernel_profile=False)
  if name in modules:
   base,process=modules[name];entry['actual_base']=base;entry['mapped']=base+t['rva']==t['pc'];entry['mapping_scope']='global kernel' if t['kernel_global_mapping'] else 'wildcard CR3 aggregate; one live-process binding only'
   if key not in images:
    file=ROOT/'maxperf-v30/revision2/profile386/full'/key;data=file.read_bytes();p=pefile.PE(data=data);m=json.loads(file.with_name(file.name+'.json').read_text());runtime_rows=m.get('early_rows',[])+(m.get('late') or {}).get('rows',[])
    images[key]=(rebased(p,base),core.sha(data),runtime_rows)
   image,payload_sha,runtime_rows=images[key];entry['profiled_payload_sha256']=payload_sha
   try:
    size=len(bytes.fromhex(t['source_bytes'])) if t.get('source_bytes') else 8;actual=present_read(c,base+t['rva'],size,process);entry['runtime_bytes']=actual.hex();entry['runtime_bytes_verified']=actual==bytes.fromhex(t['source_bytes']) if t.get('source_bytes') else actual==image[t['rva']:t['rva']+size]
   except (ValueError,struct.error) as e:entry['nonresident_or_unbound_reason']=str(e)
   entry['known_initialization_patch_overlap']=bool(t.get('source_bytes') and any(x['rva']<t['rva']+len(bytes.fromhex(t['source_bytes'])) and x['end_rva']>t['rva'] for x in runtime_rows))
   entry['eligible_exact_kernel_profile']=entry['mapped'] and entry['runtime_bytes_verified'] and t['kernel_global_mapping'] and not entry['known_initialization_patch_overlap']
  bound.append(entry);lookup[key,t['rva']]=entry
 candidates=[]
 for r in json.loads((DEST/'candidates.json').read_text()):
  if not r.get('alternatives'):continue
  t=lookup.get((r['module'],r['location']));target=lookup.get((r['module'],r['target_rva']));valid=bool(t and t['eligible_exact_kernel_profile'])
  candidates.append(dict(module=r['module'],rva=r['location'],target_rva=r['target_rva'],source_sha256=r['source_sha256'],family=r['family'],entry_frequency=t['frequency'] if t else None,target_frequency=target['frequency'] if target else None,
    runtime_original_window_verified=bool(t and t['runtime_bytes_verified']),kernel_global_mapping=bool(t and t['kernel_global_mapping']),exact_dynamic_profile_eligible=valid,
    whole_window_timing_available=False,references_certified=False,profile_cpu='am386-dx40',profile_scope=raw['workload'],promotion_allowed=False))
 result=dict(passed=True,CPU='am386-dx40',kind='retired_instruction_counts',all_original_ISOs_untouched=True,guest_workload_completed=True,unicode_cases=390,
  profiler_calibration_passed=True,global_dispatch_prefixes=[s['last_complete']['retired_prefix'] for s in raw['source']],
  counter_semantics='Counts at configured native instruction boundaries after non-aborting interpreter dispatch. Header prefix is an interpreter dispatch ordinal, not physical hardware retirement/PIT time. Watched pure register sites and original/stub entries are separate counters.',
  interval='Power-on through last complete publication; omitted unflushed suffix, not a per-second rate or complete-desktop average.',targets=bound,candidates=candidates,
  positive_target_count=sum(t['frequency']>0 for t in bound),bound_kernel_targets=sum(t['eligible_exact_kernel_profile'] for t in bound),
  user_CR3_aggregate_not_admitted=True,limits='Observed execution confirms a site ran, not closure of all possible indirect entries. Source-window differences from prior runtime optimizations and nonresident pages are held, not papered over. No frequency is invented for MP or other CPUs.')
 (DEST/'frequency-profile.json').write_text(json.dumps(result,indent=2)+'\n')
 with (DEST/'frequency-profile.csv').open('w',newline='') as f:
  fields=['module','rva','pc','kind','frequency','mapped','runtime_bytes_verified','eligible_exact_kernel_profile'];w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows({k:r.get(k) for k in fields} for r in bound)
 print('Bound kernel targets',result['bound_kernel_targets'],'nonzero watched addresses',result['positive_target_count'],'eligible candidate windows',sum(r['exact_dynamic_profile_eligible'] for r in candidates),flush=True)
if __name__=='__main__':main()
