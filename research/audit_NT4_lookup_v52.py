"""Investigate XP's branch-layout idea against exact NT4 bytes; no transplantation."""
from v52_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM
def main():
    source=REF/'sources/ntoskrnl.exe';image=pe(source.read_bytes());section=next(s for s in image.sections if s.Name.startswith(b'.386fix'))
    data=section.get_data();start=section.VirtualAddress;md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    # Try every actual CMP EAX,imm32 byte position. This does not depend on a
    # linear decoder surviving embedded tables before a dispatch block.
    patterns=[]
    for offset,byte in enumerate(data):
        if byte!=0x3d:continue
        decoded=list(md.disasm(data[offset:offset+32],start+offset,count=4))
        if len(decoded)!=4:continue
        if [o.mnemonic for o in decoded]!=['cmp','je','jb','jmp']:continue
        if not decoded[0].op_str.startswith('eax,')or decoded[0].operands[1].type!=X86_OP_IMM:continue
        patterns.append(dict(rva=start+offset,bytes=b''.join(o.bytes for o in decoded).hex(),
          key=decoded[0].operands[1].imm&0xffffffff,
          handler=decoded[1].operands[0].imm,left=decoded[2].operands[0].imm,right=decoded[3].operands[0].imm))
    manifest=read(ROOT/'kernel-386-v13/ntoskrnl.exe.manifest.json');a=manifest['shim_rva'];n=manifest['shim_size']
    retained=ROOT/'kernel-386-v13/ntoskrnl.exe';older=pe(retained.read_bytes())
    first=[dict(rva=o.address,bytes=o.bytes.hex(),asm=o.mnemonic+' '+o.op_str)for o in md.disasm(image.get_data(a,160),a)]
    emit('NT4-lookup-feasibility.json',dict(source_sha256=sha(source),section_RVA=start,section_bytes=len(data),
      comparison_schema='CMP EAX,imm32; JE handler; JB left; JMP right',matching_blocks=patterns,
      scan_every_CMP_opcode_position=True,absence_is_only_for_this_schema=True,
      source_manifest_sha256=sha(ROOT/'kernel-386-v13/ntoskrnl.exe.manifest.json'),
      retained_manifest_shim_RVA=a,retained_manifest_shim_bytes=n,
      shim_bytes_match_retained_v13=image.get_data(a,n)==older.get_data(a,n),shim_prefix=first,
      XP_method_reference=str((ROOT.parent/'xp386-port/lookup_candidate_v57.py')),
      XP_method_sha256=sha(ROOT.parent/'xp386-port/lookup_candidate_v57.py'),
      conclusion='The XP compilation schema cannot be applied blindly. A different NT4 graph requires its own byte-bound extraction, entry/recovery contracts and dynamic applicability before a candidate or timing experiment.',
      NT4_candidate_created=False,NT4_optimization_admitted=False,XP_cost_or_offset_transferred=False,
      scheduler_accounting_remains_independent=True))
    print('NT4 lookup feasibility: exact XP-schema matches',len(patterns),'; no offsets or costs transplanted',flush=True)
if __name__=='__main__':main()
