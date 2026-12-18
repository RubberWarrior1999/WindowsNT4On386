"""Recover exact module mappings from the retained v32 private capture."""
from superopt_v34 import *
from verify_runtime_v17 import PresentCapture
def main():
    folder=ROOT/'superopt-v32/profile-runtime/reports/nt4-profile32-386-run1';summary=json.loads((folder/'result.json').read_text());c=PresentCapture.__new__(PresentCapture);c.data=(folder/'guest-ram.bin').read_bytes();c.base=int(summary['kernel_base'],16)
    km=json.loads((ROOT/'kernel-386-v13/ntoskrnl.exe.manifest.json').read_text());head=c.base+km['module_list_rva'];node=c.val(head);seen=set();rows=[]
    while node!=head and node not in seen:
        seen.add(node);size=int.from_bytes(c.read(node+0x2c,2),'little');name=c.read(c.val(node+0x30),size).decode('utf-16-le').lower();rows.append(dict(module=name,base=c.val(node+0x18),kernel=True,cr3=0));node=c.val(node)
    processes=[]
    for process in summary['processes']:
        ep=int(process['eprocess'],16);cr3=c.val(ep+0x18);processes.append(dict(name=process['name'],cr3=cr3))
        if process['name'].lower()!='winlogon.exe':continue
        head=c.val(c.val(ep+0x18c)+0xc,cr3)+0xc;seen=set()
        # First pointer is in this process address space.
        node=c.val(head,cr3)
        while node!=head and node not in seen:
            seen.add(node);size=int.from_bytes(c.read(node+0x2c,2,cr3),'little');name=c.read(c.val(node+0x30,cr3),size,cr3).decode('utf-16-le').lower();rows.append(dict(module=name,base=c.val(node+0x18,cr3),kernel=False,cr3=cr3));node=c.val(node,cr3)
    result=dict(source_capture=str(folder),capture_sha256=core.sha(c.data),mappings=rows,processes=processes,requires_binding_after_new_boot=True)
    (DEST/'baseline-mappings.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(rows,indent=2),flush=True)
if __name__=='__main__':main()
