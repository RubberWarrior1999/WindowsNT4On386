"""Verify all loaded experimental records and accepted eight-byte fusions."""
from build_maxperf_v30 import *
import verify_optimization_v24 as v
from verify_optimization_v24 import present_read,PresentCapture
def main(label,profile):
 D=ROOT/'maxperf-v30/revision2';folder=D/('profile'+profile);v.DEST=folder;v.main(label,False);r=json.loads((ROOT/'reports'/label/'result.json').read_text());assert r['unicode_marker']=='0x25b0d00d' and r['unicode_error']=='0x0' and r['unicode_cases']==390
 c=PresentCapture(label,folder/'full');old=json.loads((ROOT/'kernel-386-v13/ntoskrnl.exe.manifest.json').read_text());head=c.base+old['module_list_rva'];node=c.val(head);modules={};seen=set()
 while node!=head and node not in seen:
  seen.add(node);n=int.from_bytes(c.read(node+0x2c,2),'little');name=c.read(c.val(node+0x30),n).decode('utf-16-le').lower();modules[name]=(c.val(node+0x18),0x30000);node=c.val(node)
 ep=int(next(q for q in r['processes'] if q['name'].lower()=='winlogon.exe')['eprocess'],16);cr3=c.val(ep+0x18);ldr=c.val(c.val(ep+0x18c)+0xc,cr3);head=ldr+0xc;node=c.val(head,cr3);seen=set()
 while node!=head and node not in seen:
  seen.add(node);n=int.from_bytes(c.read(node+0x2c,2,cr3),'little');name=c.read(c.val(node+0x30,cr3),n,cr3).decode('utf-16-le').lower();modules[name]=(c.val(node+0x18,cr3),cr3);node=c.val(node,cr3)
 checked=[]
 for row in json.loads((D/'boolean-rows.json').read_text()):
  if row['module']=='ntkrnlmp.exe':continue
  base,process=modules[row['module']];actual=present_read(c,base+row['rva'],8,process);assert actual==bytes.fromhex(row['replacement']),(row['module'],hex(row['rva']),actual.hex());checked.append(dict(module=row['module'],rva=row['rva'],bytes=actual.hex()))
 result=dict(passed=True,profile=profile,loaded_fusion_windows=len(checked),windows=checked,accepted_debug_boundary_change='8 bytes retained, 3 old instructions become 2',unicode_cases=390,output_history_sha256=r['unicode_output_history_sha256'],MP_boot_claimed=False,prolonged_stability_claimed=False,ISO_promoted=False)
 (ROOT/'reports'/label/'maxperf-verified.json').write_text(json.dumps(result,indent=2)+'\n');print('Experimental runtime verified',profile,len(checked),flush=True)
if __name__=='__main__':main(sys.argv[1],sys.argv[2])
