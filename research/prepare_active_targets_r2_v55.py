"""Correct one unexecuted probe by following the actual hook; no guest byte edits."""
from v55_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    prior=read(OUT/'active-route-targets.json');targets=prior['targets'];image=pe((REF/'sources/ntoskrnl.exe').read_bytes())
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;base=image.OPTIONAL_HEADER.ImageBase
    old=next(t for t in targets if t['RVA']==0xf56f0 and t['module']=='ntoskrnl.exe');bad=dict(old)
    op=next(md.disasm(image.get_data(0x40b03,15),0x40b03,count=1));assert op.mnemonic=='jmp'and op.operands[0].imm==0xf5670
    first=next(md.disasm(image.get_data(0xf5670,15),0xf5670,count=1))
    old.update(RVA=0xf5670,pc=base+0xf5670,bytes=first.bytes.hex(),labels=['actual-UD-hook-target-adaptation'],
        first_instruction=first.mnemonic+' '+first.op_str)
    added=[]
    for at,label in[(0xf2b40,'actual-CPU-detector-entry-guard'),(0xf2800,'specialized-UD-module-guard'),
        (0xdbe40,'generic-UD-assistance-dispatch'),(0xea31d,'Ring3-module-classifier'),(0xf2703,'unrecognized-assistance-native-fallback')]:
        assert not any(t['pc']==base+at for t in targets)
        ins=next(md.disasm(image.get_data(at,15),at,count=1));row=dict(id=len(targets)+1,module='ntoskrnl.exe',
            RVA=at,pc=base+at,bytes=ins.bytes.hex(),labels=[label],kind='anchored assistance route',
            first_instruction=ins.mnemonic+' '+ins.op_str,static_presence_is_not_frequency=True)
        targets.append(row);added.append(row)
    assert len({t['pc']for t in targets})==len(targets)<=256
    put(OUT/'active-route-targets-r2.txt',''.join(f"{t['pc']:x} {len(bytes.fromhex(t['bytes']))} {t['id']} {t['bytes']}\n"for t in targets).encode())
    record=dict(prior,target_count=len(targets),targets=targets,revision=2,
        supersedes_sha256=sha(OUT/'active-route-targets.json'),
        reason='Initial hardcoded 0xF56F0 was an interior byte of another helper, not the UD dispatch entry. Anchored current hook JMP resolves 0xF5670. No v55 emulator run had occurred; no measurement discarded or rerun.',
        removed_misidentified_probe=bad,anchored_added_routes=added,guest_or_observer_binary_modified=False)
    emit('active-route-targets-r2.json',record)
    emit('probe-correction-r2.json',dict(prior_probe=bad,corrected_probe=old,
        current_hook=dict(RVA=op.address,bytes=op.bytes.hex(),target=op.operands[0].imm),
        prior_target_sha256=sha(OUT/'active-route-targets.json'),new_target_sha256=sha(OUT/'active-route-targets-r2.json'),
        no_v55_runtime_measurements_existed=True,no_guest_binary_changes=True))
    print('Active probes r2:',len(targets),'unique PCs; corrected UD entry before any VM run',flush=True)

if __name__=='__main__':main()
