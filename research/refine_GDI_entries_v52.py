"""Finite dispatch targets and named-provider provenance; keep open edges explicit."""
from v52_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL
from capstone.x86 import X86_OP_IMM
from collections import Counter

def main():
    src=REF/'consumer-images/gdi32.dll';image=pe(src.read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    census=read(OUT/'GDI-indirect-classification-r1.json');slices=read(OUT/'GDI-non-IAT-slices-r1.json')
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True
    ops={}
    for s in image.sections:
        if s.Characteristics&0x20000000:
            ops.update({o.address-base:o for o in md.disasm(s.get_data(),base+s.VirtualAddress)if o.id})
    def sec(r):return next(s for s in image.sections if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData))
    def text(r,wide=False):
        b=image.get_data(r,200)
        return b.decode('utf-16-le',errors='replace').split('\0')[0]if wide else b.split(b'\0')[0].decode('ascii')
    iat={i.address:dict(module=d.dll.decode().lower(),name=i.name.decode()if i.name else None,ordinal=i.ordinal)
         for d in image.DIRECTORY_ENTRY_IMPORT for i in d.imports}
    direct=[]
    for r,o in ops.items():
        if(o.group(CS_GRP_JUMP)or o.group(CS_GRP_CALL))and o.operands[0].type==X86_OP_IMM:
            direct.append((r,o.operands[0].imm-base))
    roots={e.address for e in image.DIRECTORY_ENTRY_EXPORT.symbols}
    roots.update(struct.unpack('<I',image.get_data(e.rva,4))[0]-base
      for b in image.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3)
    # Each start is an actual decoded instruction, not a guessed disassembly offset.
    specs=[(0x298b,0x2986,list(range(9)),None),
      (0x3730,0x372b,list(range(9)),None),
      (0x3f20,0x3f14,None,(0x40a5,120)),
      (0x76e2,0x76cc,None,(0x8c7b,256)),
      (0xba94,0xba88,None,(0xbf87,19)),
      (0x2bc25,0x2bc22,[i for i in range(16)if i&~0xb==0],None),
      (0x2c128,0x2c125,list(range(16)),None),
      (0x2c40c,0x2c409,list(range(8)),None)]
    switches=[]
    for pc,start,indices,mapping in specs:
        row=next(r for r in slices['sites']if r['rva']==pc)
        if mapping:indices=sorted(set(image.get_data(*mapping)))
        table=row['table_rva'];targets=[struct.unpack('<I',image.get_data(table+4*i,4))[0]-base for i in indices]
        assert not any(0x16d32<=t<0x16d3d for t in targets)
        assert not sec(table).Characteristics&0x80000000
        sequence=[o for r,o in sorted(ops.items())if start<=r<=pc]
        assert sum(o.size for o in sequence)==pc+ops[pc].size-start
        incoming=[dict(source=a,target=b)for a,b in direct if start<b<=pc and not start<=a<pc]
        rooted=sorted(r for r in roots if start<r<=pc)
        switches.append(dict(site_rva=pc,guard_start=start,table_rva=table,indices=indices,
          targets=targets,table_section=sec(table).Name.rstrip(b'\0').decode(),
          sequence=[dict(rva=o.address-base,bytes=o.bytes.hex(),asm=o.mnemonic+' '+o.op_str)for o in sequence],
          remapping_table=mapping,external_direct_ingress_to_guard_interior=incoming,
          export_or_relocated_pointer_to_guard_interior=rooted,
          finite_targets_exclude_window=True,
          local_guard_ingress_closed=not incoming and not rooted,
          qualification='Range proof uses the recorded unsigned compare/branch or AND; assumes immutable image and no computed ingress into this guard. It does not close other computed edges.'))
    registers=[]
    for row in slices['sites']:
        if row['category']!='REGISTER_TARGET':continue
        r=row['rva']
        if r in [0x4afb,0x4b8f,0x4baf]:slot=base+0x2d124;kind='IAT_ALIAS_CALLEE_SAVED'
        elif 0xea4a<=r<=0xea80 or 0x1a439<=r<=0x1a46f or 0x1cebd<=r<=0x1cef3:slot=base+0x2d094;kind='IAT_ALIAS_CALLEE_SAVED'
        elif 0x14f57<=r<=0x1501a:slot=base+0x2d06c;kind='IAT_ALIAS_CALLEE_SAVED'
        else:slot=None;kind='GETPROCADDRESS_RESULT'if r!=0x912b else'OBJECT_CALLBACK'
        registers.append(dict(rva=r,kind=kind,provider=iat.get(slot),
          exclusion_conditional_on_loader_ABI_and_recorded_reaching_definition=bool(slot)))
    assert len(registers)==37
    groups=[]
    for group in slices['IAT_groups']:
        module=group['module'];paths=[REF/'sources'/module,REF/'consumer-images'/module]
        source=next((p for p in paths if p.exists()),None)
        result=dict(group)
        if source:
            provider=pe(source.read_bytes());exp=next((e for e in provider.DIRECTORY_ENTRY_EXPORT.symbols if e.name and e.name.decode()==group['name']),None)
            result.update(provider_path=str(source.relative_to(ROOT)),provider_sha256=sha(source),
              export_found=exp is not None,export_rva=exp.address if exp else None,
              forwarder=exp.forwarder.decode()if exp and exp.forwarder else None)
        else:result['export_found']=False
        groups.append(result)
    # Dispatch tables in .data have initialized finite targets, but write closure
    # remains a separate obligation; RW placement is never called immutable.
    mutable=[]
    for pc,table in [(0x1b0e1,0x2e5d4),(0x1b817,0x2e78c)]:
        targets=[struct.unpack('<I',image.get_data(table+4*i,4))[0]-base for i in range(1,111)]
        mutable.append(dict(site_rva=pc,table_rva=table,index_range=[1,110],initial_targets=targets,
          initial_targets_exclude_window=not any(0x16d32<=t<0x16d3d for t in targets),
          writable=bool(sec(table).Characteristics&0x80000000),runtime_writes_closed=False))
    result=dict(source_sha256=sha(src),census_sha256=sha(OUT/'GDI-indirect-classification-r1.json'),
      census_counts=census['categories'],named_IAT_providers=groups,
      IAT_export_resolution_sites=sum(r['sites']for r in groups if r.get('export_found')),
      IAT_claim='Static named export resolution only; loaded bindings, overrides and transitive callbacks are separate.',
      register_targets=registers,register_provenance_counts=dict(Counter(r['kind']for r in registers)),
      readonly_switches=switches,mutable_dispatch=mutable,
      constant_rdata_slot=dict(slot_rva=0x2d65c,target_rva=struct.unpack('<I',image.get_data(0x2d65c,4))[0]-base,section='.rdata'),
      dynamic_providers=[dict(loader='LoadLibraryW',DLL=text(0x2d414,True),first_export=text(0x2d404)),
        dict(loader='LoadLibraryW',DLL=text(0x2d638,True),first_export=text(0x2d628))],
      remaining=['Caller and object callbacks, including SEH handlers, require their entry contracts',
        'Mutable global dispatch initialization and writes',
        'Loaded IAT and GetProcAddress result binding epochs',
        'Computed ingress to switch guard interiors',
        'Code reads/copies/generated consumers and real data-code aliases'],
      all_845_accounted_for=True,indirect_entries_closed=False,system_admitted=False)
    emit('GDI-entry-refinement-r1.json',result)
    print(json.dumps(dict(IAT_export_resolution_sites=result['IAT_export_resolution_sites'],
      register_provenance_counts=result['register_provenance_counts'],readonly_switches=len(switches),
      locally_closed_guard_ingress=sum(s['local_guard_ingress_closed']for s in switches),
      mutable_dispatch_tables=len(mutable),indirect_entries_closed=False)),flush=True)

if __name__=='__main__':main()
