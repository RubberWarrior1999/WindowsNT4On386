"""Fresh NT4 proofs using the Win2000 v61/v62 search grammar, never certificates."""
from v44_common import *
import importlib,inspect,time
sys.dont_write_bytecode=True
W2K=ROOT.parent/'win2000-386-plan';sys.path.append(str(W2K))
engine=importlib.import_module('synth_x86_perf_v61')
exact_backend=importlib.import_module('exact_encoding_perf_v62')
engine.OUT=OUT/'synthesis';engine.OUT.mkdir(exist_ok=True)
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from audit_increment_v17 import Flow

def main():
    sources={Path(mod.__file__).resolve()for mod in [engine,engine.s,engine.s.m,engine.s.prior,engine.s.d,engine.s.v,exact_backend]}
    hashes={str(p):sha(p)for p in sources};rows=[]
    # NT4 locations only. No Windows 2000 offsets or measured costs are reused.
    sites=[('gdi32.dll',0x16d32,5),('ntoskrnl.exe',0x9f31,3),('ntoskrnl.exe',0xa01f,3),('user32.dll',0x222fc,4)]
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    for module,at,count in sites:
        file=OUT/'sources'/module;p=pe(file.read_bytes());instructions=list(md.disasm(p.get_data(at,48),at))[:count];raw=b''.join(bytes(i.bytes)for i in instructions)
        fixes=[r.rva for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[])for r in block.entries if r.type==3 and at<=r.rva<at+len(raw)]
        result=engine.search(raw,seconds=2,max_candidates=512);alternatives=result['alternatives'];seeds=[]
        if module=='gdi32.dll':seeds=[bytes.fromhex('8d04bf8bd68d04c63bf0')]
        if module=='ntoskrnl.exe':seeds=[bytes.fromhex('6bc328')+bytes(instructions[-1].bytes)]
        for candidate in seeds:
            proof=engine.prove(raw,candidate)
            if proof.get('proved') and not any(a['new']==candidate.hex()for a in alternatives):alternatives.append(dict(new=candidate.hex(),bytes_saved=len(raw)-len(candidate),proof=proof,origin='historical NT4 hypothesis freshly reproved; not a new discovery',integration=False))
        compact=[];exact=[]
        for a in alternatives:
            code=bytes.fromhex(a['new']);item=dict(a,scope='all 256 GPR bits and live final flags; register-only mathematical endpoint',image_sha256=sha(file),relocations=fixes,reference_and_exception_certificate=False,costs_measured_v44=None)
            if len(code)<len(raw):compact.append(item)
            if len(code)==len(raw):exact.append(item)
            if not fixes and len(code)<len(raw):
                codes,truncated=exact_backend.exact(code,len(raw),beam=16)
                for exact_code in codes:
                    proof=engine.prove(raw,exact_code)
                    if proof.get('proved'):exact.append(dict(new=exact_code.hex(),bytes_saved=0,proof=proof,scope=item['scope'],generated_by='length DP over ModRM/SIB/immediates',no_NOP_added=True,reference_and_exception_certificate=False,costs_measured_v44=None))
        flow=Flow(p);interior=sorted({t for a,t in flow.edges if at<t<at+len(raw)}|{t for t in flow.pointers.values()if at<t<at+len(raw)})
        rows.append(dict(module=module,rva=at,old=raw.hex(),instructions=[i.mnemonic+' '+i.op_str for i in instructions],image_sha256=sha(file),rooted_code=at in flow.direct or at in flow.address_taken,
            two_modes=dict(exact_length=exact,compact=compact),search_status=result['status'],nodes=result.get('nodes'),existing_optimized_code=module=='user32.dll',
            interior_static_references=interior,relocations=fixes,relocation_rewrite_certified=False,diagnostic_consumers_closed=False,indirect_entries_and_code_observers_closed=False,integrated=False))
        print('NT4 synthesis',module,hex(at),'compact',len(compact),'exact',len(exact),flush=True)
    assert all(sha(p)==h for p,h in hashes.items())
    emit('synthesis-catalog.json',dict(rows=rows,models=hashes,solver=engine.z.get_version_string(),certificates_imported=0,offsets_imported=0,measurements_imported=0,
         exclusive_modes=['exact instruction-window length without executed NOP','compaction with separately certified space/references'],certified_recovered_bytes=0,ISO_changed=False))

if __name__=='__main__':main()
