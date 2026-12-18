from v56_common import *
from audit_runtime_interlocked_v55 import Resident

def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());folder=ROOT/'performance-v55/selected-route-steady386-r2/reports/run'
    ram=folder/'guest-ram.bin';assert sha(ram)==read(folder/'result.json')['ram_sha256'];cap=Resident.__new__(Resident);cap.data=ram.read_bytes()
    prologue=image.get_data(0x40aaf,0x54);assert cap.read(image.OPTIONAL_HEADER.ImageBase+0x40aaf,len(prologue))==prologue
    assert image.get_data(0x40ae5,2)==bytes.fromhex('8bec')and image.get_data(0x40af5,1)==b'\xfc'
    emit('NTDLL-Try/selected-assistance-source-binding-r2.json',dict(parent_sha256=sha(OUT/'NTDLL-Try/selected-assistance-source-binding.json'),
        original_UD_prologue_RVA=0x40aaf,bytes=len(prologue),sha256=hashlib.sha256(prologue).hexdigest(),disk_resident_equal=True,
        actual_normal_entry_invariant='ESP=EBP after trap-frame construction; DF0 after CLD; all balanced CALL/POP and PUSH/POP prefixes preserve it',
        old_disjoint_scratch_stack_domain_did_not_include_actual_normal_frame=True,
        old_math_and_oracle_results_retained_as_separate_fragment_domain=True))
    s=(ROOT/'prove_try_worker_v56.py').read_text()
    s=s.replace("s=e.State('TryWorker');sp=s.r['esp'];frame=s.r['ebp'];target=", "s=e.State('TryWorkerR2');frame=s.r['ebp'];s.r['esp']=frame;sp=frame;target=")
    s=s.replace("regions=[('stack',sp,-4,4),('trap',frame,0,0x78),('target',target,0,4)]", "regions=[('trap',frame,-4,0x7c),('target',target,0,4)]")
    s=s.replace('(s.flags&0x200)==0','(s.flags&0x600)==0')
    s=s.replace('e.disjoint(frame,0x78,sp-64,128)','e.disjoint(frame-4,0x80,target,4)')
    s=s.replace('Try-assistant-worker-','Try-assistant-worker-r2-')
    for name in ['selected-assistance-source-binding','worker-address-injectivity','worker-normal-contract']:
        s=s.replace(name+'.json',name+'-r2.json')
    s=s.replace("'NTDLL-Try/worker-normal-'","'NTDLL-Try/worker-normal-r2-'")
    s=s.replace('trap_frame_bytes=0x78','trap_frame_bytes=0x7c,actual_ESP_equals_EBP=True,live_DF0=True')
    put(ROOT/'prove_try_worker_r2_v56.py',s.encode())
    emit('NTDLL-Try/worker-domain-revision-r2.json',dict(reason='Source prologue audit found actual ESP=EBP, which the first disjoint-scratch domain excluded',
        revision='One unified trap region including scratch DWORD atEBP-4 and saved userSS through+78h; ESP=EBP; IF0/DF0',
        old_results_not_deleted_or_claimed_actual_entry_coverage=True,new_queries_required_by_material_domain_change=True))

if __name__=='__main__':main()
