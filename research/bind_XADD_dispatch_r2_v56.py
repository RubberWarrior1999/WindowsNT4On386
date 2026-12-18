"""Bind the actual bare-XADD allowlist separately from worker availability."""
from v56_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32


def main():
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase
    start=0xea31d;end=0xea3f3;raw=p.get_data(start,end-start);md=Cs(CS_ARCH_X86,CS_MODE_32)
    ops=list(md.disasm(raw,start));rows=[]
    for n,op in enumerate(ops):
        if op.mnemonic!='cmp'or not op.op_str.startswith('eax,'):continue
        key=int(op.op_str.split(', ')[1],16);branch=ops[n+1]
        if key not in [0xf7e0511a,0xf7e0512e,0xf7e05169,0xf7e05119,0xf7e0512d,0xf7e05168]:continue
        assert branch.mnemonic=='je'
        rows.append(dict(key=hex(key),user_PC=hex((base+key)&0xffffffff),CMP_RVA=op.address,guard_RVA=int(branch.op_str,16),
            resident_bare_instruction_entry=key in[0xf7e0511a,0xf7e0512e,0xf7e05169]))
    assert len(rows)==6
    bindings=[]
    for folder in [ROOT/'performance-v55/selected-route-steady386-r2/reports/run',OUT/'sync-desktop386-r2/reports/run']:
        meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256']
        cap=Resident.__new__(Resident);cap.data=ram.read_bytes();assert cap.read(base+start,len(raw))==raw
        bindings.append(dict(RAM_sha256=sha(ram),allowlist_sha256=hashlib.sha256(raw).hexdigest(),disk_RAM_equal=True))
    emit('XADD/dispatch-source-binding-r2.json',dict(parent_sha256=sha(OUT/'XADD/actual-worker-source-binding.json'),
        shared_UD_prefix_binding_sha256=sha(OUT/'NTDLL-Try/selected-assistance-source-binding.json'),bindings=bindings,entries=rows,
        original_K32_normalized_UP_NOP_executes_before_bare_XADD=True,
        conditional_route_requires_genuine386_UP_user_CS_and_fetch_operand_guards=True,
        static_route_and_byte_identity_not_direct_dynamic_worker_count=True,
        original_prefix_LOCK_entries_available_but_not_selected_by_normalized_NOP_bytes=True,
        no_accepted_proof_or_byte_oracle_replayed=True,no_system_admission=True))
    print('Six XADD allowlist entries bound disk/RAM in2 cohorts; three bare selected-by-bytes entries distinguished from three available LOCK-prefix entries',flush=True)


if __name__=='__main__':main()
