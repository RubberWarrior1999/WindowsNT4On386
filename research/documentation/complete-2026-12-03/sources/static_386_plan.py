"""Audit direct instruction detours before changing any installed image."""
from pathlib import Path
import sys,json,hashlib,collections,struct,bisect
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86_const import X86_OP_IMM,X86_OP_REG,X86_OP_MEM
from inspect_installed_boot import FAT16
import kernel_stage1 as core
from static_386_liveness import optimize
OUT=ROOT/'kernel-386-v14';SOURCE=OUT/'source'
def digest(b):return hashlib.sha256(b).hexdigest()
def metadata_ranges(p):
    """PE metadata can be in an executable section without being code."""
    ranges=[]
    def add(at,size,kind):
        if at and size:ranges.append((at,at+size,kind))
    for index,d in enumerate(p.OPTIONAL_HEADER.DATA_DIRECTORY):
        if index!=4:add(d.VirtualAddress,d.Size,'directory-'+str(index)) # SECURITY uses file offsets.
    for group in ['DIRECTORY_ENTRY_IMPORT','DIRECTORY_ENTRY_DELAY_IMPORT']:
        for d in getattr(p,group,[]):
            if group=='DIRECTORY_ENTRY_IMPORT':
                add(d.struct.Name,len(d.dll)+1,'import-dll-name')
                add(d.struct.OriginalFirstThunk,(len(d.imports)+1)*4,'import-lookup')
                add(d.struct.FirstThunk,(len(d.imports)+1)*4,'import-iat')
            for imp in d.imports:
                at=getattr(imp,'hint_name_table_rva',0)
                if at and imp.name:add(at,2+len(imp.name)+1,'import-hint-name')
    for d in getattr(p,'DIRECTORY_ENTRY_DEBUG',[]):add(d.struct.AddressOfRawData,d.struct.SizeOfData,'debug-data')
    # ASYCFILT's 256-byte conversion lookup table is addressed by MOVZX,
    # then traversed in sixteen 16-byte rows up to base+2DF8. Its 0F CF
    # entry pair is data, despite residing in .text and decoding as BSWAP.
    try:table=p.get_data(0x2cf8,256)
    except pefile.PEFormatError:table=b''
    if len(table)==256 and digest(table)=='6708d0be39d5eb064240647ad355b5881b76a037de5a2bdc250a4352ec3be242':
        assert p.get_data(0xeaec,5)==b'\xbb'+struct.pack('<I',p.OPTIONAL_HEADER.ImageBase+0x2cf8)
        assert p.get_data(0xeaf3,4)==bytes.fromhex('0fb6141e')
        assert p.get_data(0xeb15,6)==b'\x81\xfb'+struct.pack('<I',p.OPTIONAL_HEADER.ImageBase+0x2df8)
        add(0x2cf8,256,'verified-byte-lookup-table')
    return ranges
def inspect(data,known=None,wanted_ops=None):
    p=pefile.PE(data=data);md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True
    decoded={};sections={};items=[];rejected=[];protected={p.OPTIONAL_HEADER.AddressOfEntryPoint};edges=[]
    metadata=[];excluded_metadata=[]
    for start,end,kind in sorted(metadata_ranges(p)):
        if metadata and start<=metadata[-1][1]:
            a,b,kinds=metadata[-1];metadata[-1]=(a,max(b,end),kinds|{kind})
        else:metadata.append((start,end,{kind}))
    metadata_starts=[x[0] for x in metadata]
    for sec in p.sections:
        if not sec.Characteristics&0x20000000:continue
        for i in md.disasm(sec.get_data(),sec.VirtualAddress):
            if i.id==0:continue
            position=bisect.bisect_right(metadata_starts,i.address+i.size-1)-1
            overlaps=sorted(metadata[position][2]) if position>=0 and metadata[position][1]>i.address else []
            if overlaps:
                if i.mnemonic.removeprefix('lock ') in ['xadd','cmpxchg','invlpg','bswap']:
                    excluded_metadata.append({'rva':i.address,'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str,'metadata':overlaps})
                continue
            decoded[i.address]=i;sections[i.address]=sec.VirtualAddress
            if i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL):
                if i.operands[0].type==X86_OP_IMM:
                    target=i.operands[0].imm&0xffffffff;protected.add(target);edges.append((i.address,target))
            op=i.mnemonic.removeprefix('lock ')
            if op not in ['xadd','cmpxchg','invlpg','bswap']:continue
            if wanted_ops is not None and op not in wanted_ops:continue
            if known is not None and i.address not in known:continue
            x={'rva':i.address,'size':i.size,'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str,'op':op}
            try:
                if op=='bswap':
                    x['dest_register']=i.reg_name(i.operands[0].reg);assert i.operands[0].size==4 and x['dest_register'] in core.REG
                elif op!='invlpg':
                    assert len(i.operands)==2 and all(o.size==4 for o in i.operands)
                    assert i.operands[1].type==X86_OP_REG
                    x['source_register']=i.reg_name(i.operands[1].reg);assert x['source_register'] in core.REG
                    dest=i.operands[0]
                    if dest.type==X86_OP_REG:
                        x['dest_register']=i.reg_name(dest.reg);assert x['dest_register'] in core.REG
                    else:
                        assert dest.type==X86_OP_MEM and not dest.mem.segment
                        x['memory']={'base':i.reg_name(dest.mem.base) if dest.mem.base else '',
                            'index':i.reg_name(dest.mem.index) if dest.mem.index else '',
                            'scale':dest.mem.scale,'displacement':dest.mem.disp}
                        assert all(not x['memory'][k] or x['memory'][k] in core.REG or x['memory'][k]=='esp' for k in ['base','index'])
                    assert not any(v in i.prefix for v in [0x66,0x67,0xf2,0xf3])
            except AssertionError:rejected.append(x);continue
            items.append(x)
    for exp in getattr(p,'DIRECTORY_ENTRY_EXPORT',[]).symbols if hasattr(p,'DIRECTORY_ENTRY_EXPORT') else []:protected.add(exp.address)
    reloc={}
    for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
        for entry in block.entries:
            if entry.type==0:continue
            assert entry.type==3,(entry.type,entry.rva)
            reloc[entry.rva]=entry.type
            value=int.from_bytes(p.get_data(entry.rva,4),'little')-p.OPTIONAL_HEADER.ImageBase
            if value in decoded:protected.add(value)
    excluded=[]
    # The sole BSWAP ESP candidate in this exact FPNWSRV image crosses a
    # byte lookup table's final 0F and an INT3 alignment byte. The next byte
    # is a referenced function prologue. It is data, not an instruction.
    for x in list(rejected):
        if x['rva']==0x237ba and x['bytes']=='0fcc' and p.get_data(0x2379e,30)==bytes.fromhex('000102030405060708101009101010101010100a0b0c100d1010100e0fcc'):
            assert 0x237bc in protected and p.get_data(0x237bc,3)==bytes.fromhex('83ec04')
            excluded.append(dict(item=x,reason='Lookup-table byte 0F plus INT3 padding CC; referenced function starts at 237BC.'))
            rejected.remove(x)
    assert known is None or set(known)=={x['rva'] for x in items},'Known instruction coverage mismatch'
    direct=[result for x in items if (result:=optimize(x,decoded)) is not None
            and not any(row['rva'] in protected for row in result['removed_dead_instructions'])]
    direct_ranges=[(x['rva'],x['rva']+len(bytes.fromhex(x['old_bytes']))) for x in direct]
    direct_ranges += [(row['rva'],row['rva']+len(bytes.fromhex(row['old_bytes']))) for x in direct for row in x['removed_dead_instructions']]
    direct_rvas={x['rva'] for x in direct}
    # Prefer a five-byte jump at the instruction; otherwise move the detour
    # backward within the same block. Never overwrite a known interior entry.
    addresses=sorted(decoded);index={r:n for n,r in enumerate(addresses)};windows=[];failed=[]
    for x in items:
        at=x['rva']
        if at in direct_rvas:continue
        if any(w['start']<=at<w['end'] for w in windows):continue
        candidates=[]
        for back in range(7):
            n=index[at]-back
            if n<0:continue
            st=addresses[n];chunk=[];pc=st
            while pc in decoded and sections[pc]==sections[at] and pc<at+x['size']+16:
                inst=decoded[pc];chunk.append(inst);pc+=inst.size
                if pc>=at+x['size'] and pc-st>=5:break
                if inst.group(CS_GRP_RET) or inst.mnemonic=='jmp':break
            if not (st<=at<pc and pc>=at+x['size'] and pc-st>=5):continue
            if any(st<t<pc for t in protected):continue
            if any(st<w['end'] and pc>w['start'] for w in windows):continue
            if any(st<end and pc>begin for begin,end in direct_ranges):continue
            if any(i.address<at and (i.group(CS_GRP_RET) or i.mnemonic=='jmp') for i in chunk):continue
            if any(i.mnemonic in ['loop','loope','loopne','jecxz','jcxz'] for i in chunk):continue
            # No fixup may partially intersect the stolen window.
            if any(a<pc and a+4>st and not st<=a<=pc-4 for a in reloc):continue
            candidates.append((pc-st,back,st,pc,chunk))
        if not candidates and x['op'] in ['invlpg','bswap'] and p.get_data(at+x['size'],1)==b'\xc3':
            # A 3-byte INVLPG + RET leaf is too short for E9. Relocate the
            # neighboring routine's >=10-byte prologue as another window;
            # its unused detour bytes provide a reachable E9 island.
            for aux in addresses[index[at]+1:]:
                if aux<=at+x['size']:continue
                if aux+5-at-2>127:break
                end=aux;chunk=[]
                while end in decoded and end-aux<10:
                    inst=decoded[end];chunk.append(inst);end+=inst.size
                if end-aux<10 or any(aux<t<end for t in protected) or any(aux<w['end'] and end>w['start'] for w in windows):continue
                if any(i.group(CS_GRP_RET) or i.group(CS_GRP_JUMP) or i.mnemonic=='int3' for i in chunk):continue
                windows.append({'start':aux,'end':end,'original':p.get_data(aux,end-aux).hex(),
                    'instructions':[{'rva':i.address,'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str} for i in chunk],
                    'items':[y['rva'] for y in items if aux<=y['rva']<end],'island_for':at,'island_rva':aux+5})
                windows.append({'start':at,'end':at+x['size'],'original':x['bytes'],
                    'instructions':[{'rva':at,'bytes':x['bytes'],'asm':x['asm']}],'items':[at],
                    'short_island_rva':aux+5})
                break
            else:aux=None
            if aux is not None and any(w['start']==at for w in windows):continue
        if not candidates:
            failed.append({'item':x,'nearby':[(hex(a),decoded[a].mnemonic+' '+decoded[a].op_str) for a in addresses[max(0,index[at]-3):index[at]+5]],
                           'protected_nearby':[hex(t) for t in sorted(protected) if at-16<t<at+20]});continue
        _,_,st,end,chunk=min(candidates,key=lambda a:a[:2])
        windows.append({'start':st,'end':end,'original':p.get_data(st,end-st).hex(),
                        'instructions':[{'rva':i.address,'bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str} for i in chunk],
                        'items':[y['rva'] for y in items if st<=y['rva']<end]})
    return {'sha256':digest(data),'image_base':p.OPTIONAL_HEADER.ImageBase,'items':items,'rejected':rejected,
            'windows':sorted(windows,key=lambda x:x['start']),'direct_optimizations':direct,
            'failed':failed,'excluded_data':excluded,'excluded_pe_metadata':excluded_metadata,'protected_entry_count':len(protected),'direct_edges':edges},p

def main():
    SOURCE.mkdir(parents=True,exist_ok=True);outputs=[]
    if '--cached' in sys.argv:
        previous=json.loads((OUT/'static-plan.json').read_text())
        for old in previous['modules']:
            data=(SOURCE/old['name']).read_bytes();assert digest(data)==old['sha256']
            known={x['rva'] for x in old['items']} if old['name'].endswith('.exe') else None
            plan,_=inspect(data,known);plan.update(name=old['name'],guest_path=old['guest_path']);outputs.append(plan)
            print(old['name'],len(plan['items']),'sites;',len(plan['direct_optimizations']),'direct LOCK ADD;',len(plan['failed']),'unplanned',flush=True)
        result={'modules':outputs,'total_sites':sum(len(x['items']) for x in outputs),
                'unplanned_sites':sum(len(x['failed']) for x in outputs),'rejected_forms':sum(len(x['rejected']) for x in outputs)}
        (OUT/'static-plan.json').write_text(json.dumps(result,indent=2)+'\n')
        print('TOTAL',result['total_sites'],'unplanned',result['unplanned_sites'],'rejected',result['rejected_forms'],flush=True)
        return
    fs=FAT16(ROOT/'vm/original-386/disk-386-v13.img')
    for path,e in fs.files.items():
        if not path.lower().endswith(('.sys','.dll','.exe')):continue
        if path.endswith('/NTOSKRNL.EXE'):continue
        data=fs.content(path)
        if not data.startswith(b'MZ'):continue
        try:
            p=pefile.PE(data=data,fast_load=True);p.parse_data_directories([1])
        except pefile.PEFormatError:continue
        imports=[x.dll.decode().lower() for x in getattr(p,'DIRECTORY_ENTRY_IMPORT',[])]
        if not any(x in ['ntoskrnl.exe','hal.dll','win32k.sys'] for x in imports):continue
        plan,_=inspect(data)
        if not plan['items'] and not plan['rejected']:continue
        name=path.rsplit('/',1)[1].lower();plan['name']=name;plan['guest_path']=path
        (SOURCE/name).write_bytes(data);outputs.append(plan)
        print(name,len(plan['items']),'sites;',len(plan['direct_optimizations']),'direct LOCK ADD;',len(plan['failed']),'unplanned;',len(plan['rejected']),'unsupported forms',flush=True)
    fs.close()
    for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
        data=(ROOT/'kernel-386-v13'/name).read_bytes();m=json.loads((ROOT/'kernel-386-v13'/(name+'.manifest.json')).read_text())
        plan,_=inspect(data,{x['rva'] for x in m['items']});plan.update(name=name,guest_path='/WINNT/SYSTEM32/NTOSKRNL.EXE' if name=='ntoskrnl.exe' else None)
        (SOURCE/name).write_bytes(data);outputs.append(plan)
        print(name,len(plan['items']),'sites;',len(plan['direct_optimizations']),'direct LOCK ADD;',len(plan['failed']),'unplanned',flush=True)
    result={'modules':outputs,'total_sites':sum(len(x['items']) for x in outputs),
            'unplanned_sites':sum(len(x['failed']) for x in outputs),'rejected_forms':sum(len(x['rejected']) for x in outputs)}
    (OUT/'static-plan.json').write_text(json.dumps(result,indent=2)+'\n')
    print('TOTAL',result['total_sites'],'unplanned',result['unplanned_sites'],'rejected',result['rejected_forms'],flush=True)
if __name__=='__main__':main()
