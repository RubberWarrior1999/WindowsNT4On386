"""Verify composed runtime gates, exact Boolean windows and Unicode outputs."""
from build_boolean_v25 import *
import verify_optimization_v24 as v
from verify_optimization_v24 import present_read,PresentCapture

def main(label,native=False):
    v.DEST=DEST;v.main(label,native);folder=ROOT/'reports'/label;r=json.loads((folder/'result.json').read_text());assert r['unicode_marker']=='0x25b0d00d' and r['unicode_error']=='0x0' and r['unicode_cases']==390
    c=PresentCapture(label,DEST/'full');old=json.loads((ROOT/'kernel-386-v13/ntoskrnl.exe.manifest.json').read_text());head=c.base+old['module_list_rva'];node=c.val(head);modules={};seen=set()
    while node!=head and node not in seen:
        seen.add(node);n=int.from_bytes(c.read(node+0x2c,2),'little');name=c.read(c.val(node+0x30),n).decode('utf-16-le').lower();modules[name]=(c.val(node+0x18),0x30000);node=c.val(node)
    ep=int(next(x for x in r['processes'] if x['name'].lower()=='winlogon.exe')['eprocess'],16);cr3=c.val(ep+0x18);ldr=c.val(c.val(ep+0x18c)+0xc,cr3);head=ldr+0xc;seen=set()
    node=c.val(head,cr3)
    while node!=head and node not in seen:
        seen.add(node);n=int.from_bytes(c.read(node+0x2c,2,cr3),'little');name=c.read(c.val(node+0x30,cr3),n,cr3).decode('utf-16-le').lower();modules[name]=(c.val(node+0x18,cr3),cr3);node=c.val(node,cr3)
    rows=[]
    for row in json.loads((DEST/'admission.json').read_text())['candidates']:
        key=row['module']
        if key=='ntkrnlmp.exe':continue
        base,process=modules[key];expected=bytes.fromhex(row['original'] if native else row['replacement']);actual=present_read(c,base+row['rva'],8,process);assert actual==expected,(key,hex(row['rva']),actual.hex(),expected.hex());rows.append(dict(module=key,rva=row['rva'],bytes=actual.hex()))
    result=dict(passed=True,label=label,native_486=native,Boolean_windows_checked=len(rows),windows=rows,all_three_instruction_boundaries_preserved=True,unicode_functional_cases=390,unicode_output_history_sha256=r['unicode_output_history_sha256'],unicode_QPC_ticks=r['unicode_QPC_ticks'],unicode_QPC_frequency=r['unicode_QPC_frequency'],no_debug_or_pagefault_handler_modified=True,MP_live_boot_claimed=False)
    (folder/'boolean-verified.json').write_text(json.dumps(result,indent=2)+'\n');print('Boolean RAM and Unicode verification passed',len(rows),'windows',flush=True)

if __name__=='__main__':main(sys.argv[1],len(sys.argv)>2 and sys.argv[2]=='native')
