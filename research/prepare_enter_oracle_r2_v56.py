from v56_common import *
p=ROOT/'qualify_ntdll_enter_v56.py';s=p.read_text()
old="u.mem_write(gdt+8,descriptor);u.reg_write(U.UC_X86_REG_GDTR,(0,gdt,0xfff,0));u.reg_write(U.UC_X86_REG_FS,8)"
new="""u.mem_write(gdt+8,descriptor)
    u.mem_write(gdt+16,bytes.fromhex('ffff00000092cf00'))
    u.mem_write(gdt+24,bytes.fromhex('ffff0000009acf00'))
    u.reg_write(U.UC_X86_REG_GDTR,(0,gdt,0xfff,0))
    u.reg_write(U.UC_X86_REG_CS,24);u.reg_write(U.UC_X86_REG_SS,16);u.reg_write(U.UC_X86_REG_DS,16);u.reg_write(U.UC_X86_REG_ES,16);u.reg_write(U.UC_X86_REG_FS,8)"""
assert old in s;s=s.replace(old,new).replace('RtlEnter-independent-byte-oracle.json','RtlEnter-independent-byte-oracle-r2.json')
s=s.replace('FS_descriptor_loaded_and_first_read_effective_address_verified=True,','FS_descriptor_loaded_and_first_read_effective_address_verified=True,flat_CS_DS_SS_ES_explicit_32bit_descriptors=True,fixture_CPL0_not_a_user_mode_fault_certificate=True,')
put(ROOT/'qualify_ntdll_enter_r2_v56.py',s.encode())
emit('NTDLL/FS-oracle-fixture-revision.json',dict(old_driver_sha256=sha(p),new_driver_sha256=sha(ROOT/'qualify_ntdll_enter_r2_v56.py'),
    first_invalid_read_address=0x800,first_fault_at_RET_due_to_implicit_16bit_stack_after_GDT_loading=True,
    FS_translation_was_already_correct=True,change='Explicit flat32 CS/SS/DS/ES descriptors plus existing TEB FS descriptor',
    source_NTDLL_unchanged=True,failed_first_driver_and_diagnosis_preserved=True))
