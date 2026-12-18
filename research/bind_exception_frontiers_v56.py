"""Bind selected #DB/#UD/#PF gates and entry bytes; no handler simulation."""
from v56_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32


def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());original=pe((ROOT/'performance-v55/original-sources/ntoskrnl.exe').read_bytes())
    base=image.OPTIONAL_HEADER.ImageBase;md=Cs(CS_ARCH_X86,CS_MODE_32);captures=[]
    for folder in[ROOT/'performance-v55/selected-route-steady386-r2/reports/run',OUT/'CAS-window386-r1/reports/run']:
        meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256'];c=Resident.__new__(Resident);c.data=ram.read_bytes()
        idt=struct.unpack('<I',c.read(0xffdff038,4))[0];gates=[]
        for vector,label in[(1,'#DB'),(6,'#UD'),(14,'#PF')]:
            gate=c.read(idt+vector*8,8);lo,sel,attr,hi=struct.unpack('<4H',gate);typ=(attr>>8)&15
            assert typ==14 and sel==8;target=lo|(hi<<16);rva=target-base
            raw=c.read(target,96);disk=image.get_data(rva,96);old=original.get_data(rva,96);assert raw==disk
            gates.append(dict(vector=vector,label=label,descriptor=gate.hex(),type=typ,selector=sel,target=target,RVA=rva,
                entry_window_bytes=96,disk_RAM_sha256=hashlib.sha256(raw).hexdigest(),disk_RAM_equal=True,
                original_entry_window_equal=old==raw,original_differences=[dict(offset=n,original=a,resident=b)for n,(a,b)in enumerate(zip(old,raw))if a!=b],
                instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in md.disasm(raw,rva)]))
        captures.append(dict(folder=str(folder.relative_to(ROOT)),RAM_sha256=sha(ram),IDT=idt,gates=gates))
    emit('exception-frontiers/source-binding.json',dict(captures=captures,
        NMI_separate_taskgate_binding_sha256=sha(OUT/'native-NMI/taskgate-source-binding.json'),
        original_entry_prefix_identity_not_whole_handler_identity=True,
        actual_gates_not_a_dynamic_exception_count=True,
        no_DB_PF_UD_delivery_OR_handler_return_or_recovery_test=True,
        native_UD_adaptation_hook_and_return_contracts_remain_separate=True,
        no_empty_handler_model_used_as_native_recovery_certificate=True,no_system_patch_or_admission=True))
    print('Selected #DB/#UD/#PF interrupt gates and96B entry windows bound in2 captures; NMI taskgate kept separate; no delivery/recovery certificate',flush=True)


if __name__=='__main__':main()
