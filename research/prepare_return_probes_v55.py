from v55_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    previous=read(OUT/'active-route-targets-r6.json');targets=previous['targets'];image=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    for at,label in[(0xf2bfa,'CPU-detector-genuine386-return'),(0xf2c32,'CPU-compatible-return'),
        (0x3e413,'Compare64-native-return'),(0x3e378,'SListPop-native-return'),
        (0x3e388,'SListPush-native-return'),(0x3e456,'AddLarge-native-return')]:
        i=next(md.disasm(image.get_data(at,15),at,count=1));assert i.mnemonic=='ret'
        assert not any(t['pc']==base+at for t in targets)
        targets.append(dict(id=len(targets)+1,module='ntoskrnl.exe',RVA=at,pc=base+at,bytes=i.bytes.hex(),labels=[label],
            kind='selected function return-instruction observation',first_instruction=i.mnemonic+' '+i.op_str,
            static_presence_is_not_frequency=True,entry_return_pairing_not_inferred=True))
    put(OUT/'active-route-targets-r7.txt',''.join(f"{t['pc']:x} {len(bytes.fromhex(t['bytes']))} {t['id']} {t['bytes']}\n"for t in targets).encode())
    emit('active-route-targets-r7.json',dict(previous,revision=7,target_count=len(targets),targets=targets,
        previous_revision_sha256=sha(OUT/'active-route-targets-r6.json'),
        return_counts_are_instruction_observations_not_individual_call_pairing=True))
    protocol=read(OUT/'branch-route-predeclared-r4.json');protocol.update(revision=5,target_sha256=sha(OUT/'active-route-targets-r7.json'),
        return_frontiers_observed=True,no_new_candidate_admitted_from_equal_counts=True)
    emit('branch-route-predeclared-r5.json',protocol)
    print('Final predicate cohort targets:',len(targets),'unique PCs, six selected return frontiers; no per-call trace',flush=True)

if __name__=='__main__':main()
