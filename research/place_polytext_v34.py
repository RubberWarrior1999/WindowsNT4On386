"""Isolated callable function copies; original GDI code and exports untouched.

This validates a benchmark placement, not reclamation of the original function.
No entry detour or CPU selector is inserted into the production API path.
"""
from superopt_v34 import *
from inspect_installed_boot import FAT16
import capstone as cs,struct
START=0x16d05;END=0x16dfc;WINDOW=0x16d32;AFTER=0x16d3d
LAB=DEST/'polytext-placement';LAB.mkdir(exist_ok=True)
def align(n,a):return (n+a-1)//a*a
def copy_function(pe,newstart,replacement):
    old=pe.get_data(START,END-START);ins=list(MD.disasm(old,START));assert sum(i.size for i in ins)==len(old)
    mapping={};cursor=newstart;pieces=[]
    for i in ins:
        if WINDOW<i.address<AFTER:continue
        mapping[i.address]=cursor;blob=replacement if i.address==WINDOW else bytes(i.bytes);pieces.append((i,blob));cursor+=len(blob)
    output=bytearray();references=[]
    for i,blob in pieces:
        current=mapping[i.address]
        if i.address!=WINDOW and (i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL)):
            assert len(i.operands)==1 and i.operands[0].type==X86_OP_IMM,'Indirect control transfer needs independent closure'
            oldtarget=i.operands[0].imm
            target=mapping.get(oldtarget,oldtarget)
            if START<=oldtarget<END:assert oldtarget in mapping,'Incoming transfer to eliminated window interior'
            data=bytearray(blob);width=i.imm_size;assert width in [1,4];value=target-(current+i.size);assert -(1<<(8*width-1))<=value<(1<<(8*width-1))
            data[i.imm_offset:i.imm_offset+width]=value.to_bytes(width,'little',signed=True);blob=bytes(data)
            decoded=next(MD.disasm(blob,current));assert decoded.size==i.size and decoded.operands[0].imm==target
            references.append(dict(old_pc=i.address,new_pc=current,old_target=oldtarget,new_target=target,kind=i.mnemonic))
        output+=blob
    assert len(output)==cursor-newstart
    # Retained memory instructions/calls occur in the same order with the same
    # operands and stack layout. Only pure registers/CMP inside the window vary.
    original_memory=[(i.mnemonic,i.op_str) for i in ins if any(o.type==xc.X86_OP_MEM for o in i.operands) and i.mnemonic!='lea']
    copied=list(MD.disasm(bytes(output),newstart));new_memory=[(i.mnemonic,i.op_str) for i in copied if any(o.type==xc.X86_OP_MEM for o in i.operands) and i.mnemonic!='lea'];assert original_memory==new_memory
    assert len([i for i in ins if i.mnemonic.startswith('ret')])==len([i for i in copied if i.mnemonic.startswith('ret')])
    return bytes(output),dict(entry_rva=newstart,window_rva=mapping[WINDOW],after_window=mapping[AFTER],size=len(output),mapping={hex(k):v for k,v in mapping.items()},references=references,
        retained_memory_operands_and_order=True,indirect_control_in_function=False,original_SEH_prologue=False,original_body_reclaimed=False)
def main():
    fs=FAT16(DEST/'workload-runtime/vm/disk-cas-lab.img');original=fs.content('/WINNT/SYSTEM32/GDI32.DLL');fs.close();pe=pefile.PE(data=original)
    expected=next(r['old'] for r in json.loads((ROOT/'superopt-v33/transfer-candidates.json').read_text()) if r['module']=='gdi32.dll' and r['location']==WINDOW);old=bytes.fromhex(expected);assert pe.get_data(WINDOW,len(old))==old
    for block in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]):
        assert not any(e.type and START<=e.rva<END for e in block.entries),'New absolute fields need explicit relocated copies'
    native=assemble('imul eax,edi,40',32)+old[5:];fused=assemble('lea eax,[edi+edi*4]',32)+old[5:7]+assemble('lea eax,[esi+eax*8]',32)+old[-2:]
    sa=pe.OPTIONAL_HEADER.SectionAlignment;fa=pe.OPTIONAL_HEADER.FileAlignment;rva=align(pe.OPTIONAL_HEADER.SizeOfImage,sa);raw=align(len(original),fa)
    header=pe.sections[0].get_file_offset()+40*len(pe.sections);assert header+40<=pe.OPTIONAL_HEADER.SizeOfHeaders and header+40<=min(s.PointerToRawData for s in pe.sections if s.PointerToRawData)
    header_moves=[];working=bytearray(original)
    if original[header:header+40]!=bytes(40):
        # The existing low-alignment NT4 image stores its bound-import table
        # immediately after the last section header. Move this self-relative
        # metadata intact within verified unused header space, not code/data.
        directory=pe.OPTIONAL_HEADER.DATA_DIRECTORY[11];a=directory.VirtualAddress;n=directory.Size;target=0x800
        assert a==header and n>=40 and a+n<=pe.OPTIONAL_HEADER.SizeOfHeaders
        assert target+n<=pe.OPTIONAL_HEADER.SizeOfHeaders and original[target:target+n]==bytes(n)
        assert not any(e.type and a<=e.rva<a+n for b in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries)
        working[target:target+n]=original[a:a+n];working[a:a+n]=bytes(n);struct.pack_into('<I',working,directory.get_field_absolute_offset('VirtualAddress'),target)
        header_moves.append(dict(kind='Self-relative bound import directory',old_rva=a,new_rva=target,bytes=n,module_names_offsets_unchanged=True))
    code=bytearray();variants=[]
    for name,replacement in [('original',old),('compact-imul',native),('fused-affine',fused)]:
        while len(code)%16:code+=b'\xcc' # Unreachable separation, never timed or reused as free space.
        program,meta=copy_function(pe,rva+len(code),replacement);proof=prove34(old,replacement,export=True);assert proof['proved'];variants.append(dict(name=name,**meta,pure_window=replacement.hex(),window_proof=proof));code+=program
    raw_size=align(len(code),fa);result=working;result.extend(bytes(raw-len(result)));result.extend(code);result.extend(bytes(raw_size-len(code)))
    struct.pack_into('<8sIIIIIIHHI',result,header,b'.p34txt\0',len(code),rva,raw_size,raw,0,0,0,0,0x60000020)
    struct.pack_into('<H',result,pe.FILE_HEADER.get_field_absolute_offset('NumberOfSections'),len(pe.sections)+1)
    struct.pack_into('<I',result,pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),rva+align(len(code),sa));struct.pack_into('<I',result,pe.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),pe.OPTIONAL_HEADER.SizeOfCode+raw_size)
    out=pefile.PE(data=result);struct.pack_into('<I',result,out.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),out.generate_checksum());out=pefile.PE(data=result)
    for a,b in zip(pe.sections,out.sections):
        assert a.VirtualAddress==b.VirtualAddress and a.Characteristics==b.Characteristics and a.get_data()==b.get_data()
    assert pe.get_data(START,END-START)==out.get_data(START,END-START)
    assert [(e.name,e.address,e.forwarder) for e in pe.DIRECTORY_ENTRY_EXPORT.symbols]==[(e.name,e.address,e.forwarder) for e in out.DIRECTORY_ENTRY_EXPORT.symbols]
    assert [(e.name,e.struct.TimeDateStamp) for e in getattr(pe,'DIRECTORY_ENTRY_BOUND_IMPORT',[])]==[(e.name,e.struct.TimeDateStamp) for e in getattr(out,'DIRECTORY_ENTRY_BOUND_IMPORT',[])]
    assert out.sections[-1].Characteristics==0x60000020 and not out.sections[-1].Characteristics&0x80000000
    file=LAB/'GDI32.DLL';file.write_bytes(result)
    metadata=dict(passed=True,kind='Explicitly callable benchmark copies; not an API-entry replacement',source_sha256=core.sha(original),output_sha256=core.sha(result),preferred_base=pe.OPTIONAL_HEADER.ImageBase,
        original_SizeOfImage=pe.OPTIONAL_HEADER.SizeOfImage,new_SizeOfImage=out.OPTIONAL_HEADER.SizeOfImage,original_function=[START,END],original_code_and_all_exports_preserved=True,
        original_section_permissions_preserved=True,new_section_RX_not_writable=True,new_section_growth_bytes=raw_size,header_metadata_moves=header_moves,variants=variants,
        data_fault_contract='Every retained data access and call has identical operands, stack shape, register/flag state at the replaced pure window exit. New PCs map through the emitted address ledger. No claim of eliminating demand instruction-page faults; Windows benchmark locks and validates code before timing.',
        unresolved_for_production=['Full-module packing/reclamation and old interior references','Whole-system loader/debug/exception integration stability'],production_integration=False,bytes_reclaimed=0,trampolines_removed=0)
    (LAB/'placement.json').write_text(json.dumps(metadata,indent=2)+'\n');print('PolyText benchmark placement structurally verified; original API untouched',flush=True)
if __name__=='__main__':main()
