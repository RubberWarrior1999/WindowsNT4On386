"""Close the actual steady-state helper CFG, not its inherited on-disk activation detour."""
from v55_common import *
from audit_irq_memory_v55 import cfg
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    binding=read(OUT/'selected-route-full-resident-binding-r2.json');image=pe((REF/'sources/ntoskrnl.exe').read_bytes())
    body=next(r for r in binding['full_selected_body_bindings']if r['name']=='PrepareWrite');raw=bytes.fromhex(body['resident_bytes'])
    class ResidentBody:
        def get_data(self,at,n):
            if body['RVA']<=at<body['RVA']+len(raw):return raw[at-body['RVA']:at-body['RVA']+n]
            return image.get_data(at,n)
    steady=cfg(ResidentBody(),0xf2c40);installer=cfg(image,0xfbe50)
    assert not steady['external_edges']and any(e['kind']=='ret'for e in steady['ends'])
    assert {r['destination']for r in steady['calls']}=={0x2cb0a,0x43b2c}
    assert not installer['calls']and not installer['external_edges']and any(e['kind']=='ret'for e in installer['ends'])
    emit('resident-PrepareWrite-CFG-closure-r2.json',dict(binding_sha256=sha(OUT/'selected-route-full-resident-binding-r2.json'),
        supersedes_disk_only_return_path_in='native-IRQ-and-assistance-memory-contracts.json',
        steady_state_CFG=steady,one_time_inherited_installer_CFG=installer,
        steady_state_direct_MDL_allocations=False,installer_direct_MDL_allocations=False,
        transitive_MmAccessFault_allocation_and_lifetime_still_open=True,
        original_disk_detour_is_real_but_not_steady_state=True,
        no_new_v55_kernel_patch_installed=True))
    prior=read(OUT/'active-route-targets-r3.json');targets=prior['targets'];base=image.OPTIONAL_HEADER.ImageBase;md=Cs(CS_ARCH_X86,CS_MODE_32)
    points=[(0xf2de0,'PrepareWrite-native-MM-call',None),(0xf2e34,'PrepareWrite-faultin-read',None),
        (0xf2e48,'PrepareWrite-steady-return-frontier',bytes.fromhex('5f')),
        (0xfbe50,'inherited-v25-late-activation-entry',None),(0xfbf2f,'inherited-v25-activation-state-publication',None),
        (0xf9ea4,'CAS-private-native-MM-call',None)]
    for at,label,override in points:
        assert not any(t['pc']==base+at for t in targets)
        i=next(md.disasm(override or image.get_data(at,15),at,count=1))
        targets.append(dict(id=len(targets)+1,module='ntoskrnl.exe',RVA=at,pc=base+at,bytes=i.bytes.hex(),labels=[label],
            kind='active assistance memory or inherited initialization frontier',first_instruction=i.mnemonic+' '+i.op_str,
            static_presence_is_not_frequency=True,expected_resident_restored_state=override is not None))
    put(OUT/'active-route-targets-r4.txt',''.join(f"{t['pc']:x} {len(bytes.fromhex(t['bytes']))} {t['id']} {t['bytes']}\n"for t in targets).encode())
    emit('active-route-targets-r4.json',dict(prior,revision=4,target_count=len(targets),targets=targets,
        previous_revision_sha256=sha(OUT/'active-route-targets-r3.json'),
        expected_early_mismatch_on_return_frontier='Disk JMP before inherited activation; target expects restored POP EDI. Count late-activation entries separately; do not call a mismatch a certified unexpected state.',
        steady_state_CFG_sha256=sha(OUT/'resident-PrepareWrite-CFG-closure-r2.json')))
    protocol=read(OUT/'branch-route-predeclared.json');protocol.update(target_sha256=sha(OUT/'active-route-targets-r4.json'),
        revision=2,actual_selected_steady_state_bytes_explicit=True,
        additional_obligation='Measure direct native-MM slow calls and original v25 self-restoration, not just helper entries; do not confuse startup installer with hot path')
    emit('branch-route-predeclared-r2.json',protocol)
    print('Actual resident helper CFG closed:',len(steady['instructions']),'instructions; inherited installer isolated;',len(targets),'selected probes prepared',flush=True)

if __name__=='__main__':main()
