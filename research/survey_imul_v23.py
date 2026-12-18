"""All x86 PE files on v22: IMUL/MUL forms and proven local constants.

Full-CD coverage inventory is lightweight and does not authorize patches.
Preserve only PEs containing constant multiplications, use two scratch files.
"""
from imul_synthesis_v23 import *
from static_386_plan import metadata_ranges
import ctypes,io,re,bisect
from capstone.x86_const import X86_OP_MEM
ALIAS={v:v for v in ['eax','ebx','ecx','edx','esi','edi','ebp','esp']};ALIAS.update(FULL)
for r in ['eax','ebx','ecx','edx']:
    ALIAS[r[1]+'l']=r;ALIAS[r[1]+'h']=r


def scan(data):
    p=pefile.PE(data=data);md=Cs(CS_ARCH_X86,CS_MODE_32);md.skipdata=True;detail=Cs(CS_ARCH_X86,CS_MODE_32);detail.detail=True
    ranges=metadata_ranges(p);ins=[]
    for sec in p.sections:
        if sec.Characteristics&0x20000000:
            ins.extend((a,n,m,o) for a,n,m,o in md.disasm_lite(sec.get_data(),sec.VirtualAddress) if not any(a<b and a+n>s for s,b,k in ranges))
    entries={p.OPTIONAL_HEADER.AddressOfEntryPoint}
    if hasattr(p,'DIRECTORY_ENTRY_EXPORT'):entries.update(x.address for x in p.DIRECTORY_ENTRY_EXPORT.symbols if not x.forwarder)
    for a,n,m,o in ins:
        if m.startswith('j') or m.startswith('loop') or m=='call':
            try:entries.add(int(o,16))
            except ValueError:pass
    for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
        for r in block.entries:
            if r.type==3:entries.add(int.from_bytes(p.get_data(r.rva,4),'little')-p.OPTIONAL_HEADER.ImageBase)
    constants={};rows=[];previous=None
    for index,(a,n,m,o) in enumerate(ins):
        if a in entries or previous!=a:constants.clear()
        previous=a+n
        if m in ['imul','mul']:
            i=next(detail.disasm(p.get_data(a,n),a));ops=i.operands;width=ops[0].size*8;const=None;origin=None;variable=None;dest=None
            if m=='imul' and len(ops)==3 and ops[-1].type==X86_OP_IMM:
                width=ops[0].size*8;raw=ops[-1].imm&((1<<width)-1);const=raw-(1<<width) if raw>>(width-1) else raw
                origin=dict(kind='immediate',encoded_bits=i.imm_size*8);dest=i.reg_name(ops[0].reg);variable=i.reg_name(ops[1].reg) if ops[1].type==X86_OP_REG else None
            elif m=='imul' and len(ops)==2:
                dest=i.reg_name(ops[0].reg);known=[]
                for op in ops:
                    if op.type==X86_OP_REG and (i.reg_name(op.reg),width) in constants:known.append((op,constants[(i.reg_name(op.reg),width)]))
                if known:
                    op,c=known[-1];const=c['value'];origin=dict(kind='loaded_register',register=i.reg_name(op.reg),definition_rva=c['rva'])
                    other=ops[0] if op is ops[1] else ops[1]
                    # Capstone returns the same operand objects from the cached list.
                    other=ops[1] if op.reg==ops[0].reg else ops[0]
                    variable=i.reg_name(other.reg) if other.type==X86_OP_REG else None
            row=dict(rva=a,bytes=p.get_data(a,n).hex(),asm=m+' '+o,width=width,operands=len(ops),mnemonic=m,
                     constant=const,constant_origin=origin,destination=dest,variable_register=variable,
                     memory_operand=any(x.type==X86_OP_MEM for x in ops),double_width=len(ops)==1,
                     next_instructions=[dict(rva=aa,size=nn,asm=mm+' '+oo,bytes=p.get_data(aa,nn).hex()) for aa,nn,mm,oo in ins[index+1:index+4]],
                     context=[dict(rva=aa,asm=mm+' '+oo) for aa,nn,mm,oo in ins[max(0,index-4):index]])
            if const is not None and len(ops)>1:
                row['old_cycles_386']=cycles(const)
                if variable and width in [16,32]:
                    options=alternatives(const,dest,variable,width)
                    row['alternatives']=options[:16]
                    fitting=[x for x in options if x['size']==n and x['cycles']<row['old_cycles_386'][0]]
                    row['exact_size_options']=fitting[:8]
                    if ops[-1].type==X86_OP_IMM and len(ops)==3:
                        # Fused multiply/add only if ADD keeps another register.
                        following=ins[index+1] if index+1<len(ins) else None
                        if following and following[0]==a+n and following[2]=='add':
                            j=next(detail.disasm(p.get_data(following[0],following[1]),following[0]))
                            if len(j.operands)==2 and all(x.type==X86_OP_REG for x in j.operands) and j.reg_name(j.operands[0].reg)==dest:
                                addend=j.reg_name(j.operands[1].reg)
                                if addend!=dest and const in [1,2,4,8] and variable not in ['esp','sp']:
                                    asm=f'lea {dest},[{FULL.get(addend,addend)}+{FULL.get(variable,variable)}*{const}]'
                                    b=core.assemble(asm,a);row['fused_add']=dict(asm=asm,bytes=b.hex(),size=len(b),original_size=n+j.size,end_rva=j.address+j.size,cycles=2)
                else:row['rejection']='Memory input: no load may be removed or replaced by address calculation; fault/access-width proof required.'
            elif row['double_width']:row['rejection']='Full double-width product and CF/OF require complete proof; no truncating replacement approved.'
            else:row['rejection']='Multiplier not a proven local constant; cross-block/imported/read-only data constants remain unproved.'
            rows.append(row)
        # Track immediate/register constants conservatively within one block.
        if m=='mov':
            match=re.fullmatch(r'(e(?:ax|bx|cx|dx|si|di|bp|sp)|ax|bx|cx|dx|si|di|bp|sp), (-?0x[0-9a-f]+|-?\d+)',o)
            if match:
                reg=match[1];width=32 if reg.startswith('e') else 16;value=int(match[2],0)&((1<<width)-1);value-= (1<<width) if value>>(width-1) else 0
                root=ALIAS[reg];constants={k:v for k,v in constants.items() if ALIAS.get(k[0])!=root};constants[(reg,width)]=dict(value=value,rva=a);continue
            match=re.fullmatch(r'(e[a-z]{2}|[abcd]x|[sd]i|[bs]p), (e[a-z]{2}|[abcd]x|[sd]i|[bs]p)',o)
            if match:
                dst,src=match.groups();width=32 if dst.startswith('e') else 16;old=constants.get((src,width));root=ALIAS.get(dst,dst)
                constants={k:v for k,v in constants.items() if ALIAS.get(k[0],k[0])!=root}
                if old:constants[(dst,width)]=old
                continue
        if m.startswith('j') or m.startswith('loop') or m.startswith('ret') or m in ['call','int','int3','iret','iretd','sysenter']:
            constants.clear();continue
        if constants:
            i=next(detail.disasm(p.get_data(a,n),a),None)
            if i and i.id:
                _,written=i.regs_access();roots={ALIAS.get(i.reg_name(x),i.reg_name(x)) for x in written}
                constants={k:v for k,v in constants.items() if ALIAS.get(k[0],k[0]) not in roots}
            else:constants.clear()
    return rows


def main():
    EX.mkdir(exist_ok=True);keep=EX/'pe-candidates';keep.mkdir(exist_ok=True)
    fs=ctypes.WinDLL('setupapi').SetupDecompressOrCopyFileW;fs.argtypes=[ctypes.c_wchar_p,ctypes.c_wchar_p,ctypes.c_void_p];fs.restype=ctypes.c_uint
    cd=iso.pycdlib.PyCdlib();assert iso.digest(SOURCE)==SOURCE_SHA;cd.open(str(SOURCE));paths=[]
    extensions=['EXE','DLL','SYS','DRV','TSP','OCX','CPL','ACM','SCR','AX','EX_','DL_','SY_','DR_','TS_','OC_','CP_','AC_','SC_','AX_']
    for directory,_,files in cd.walk(iso_path='/'):
        if directory.startswith('/I386') or '/X86' in directory or '/I386/' in directory:
            paths.extend(directory.rstrip('/')+'/'+name for name in files if name.split(';')[0].rsplit('.',1)[-1] in extensions)
    packed_seen={};expanded_seen={};modules=[];failures=[]
    for number,path in enumerate(sorted(paths),1):
        raw=iso.extract(cd,path);packed_hash=core.sha(raw)
        if packed_hash in packed_seen:packed_seen[packed_hash]['aliases'].append(path);continue
        if raw[:4] in [b'MSCF',b'SZDD']:
            if raw[:4]==b'MSCF' and int.from_bytes(raw[28:30],'little')!=1:failures.append(dict(path=path,error='multifile CAB'));continue
            (EX/'scratch.cab').write_bytes(raw);status=fs(str(EX/'scratch.cab'),str(EX/'scratch.bin'),None)
            if status:failures.append(dict(path=path,error=status));continue
            raw=(EX/'scratch.bin').read_bytes()
        if raw[:2]!=b'MZ':continue
        try:
            p=pefile.PE(data=raw,fast_load=True)
            if p.FILE_HEADER.Machine!=0x14c:continue
        except pefile.PEFormatError:continue
        key=core.sha(raw)
        if key in expanded_seen:expanded_seen[key]['aliases'].append(path);packed_seen[packed_hash]=expanded_seen[key];continue
        rows=scan(raw);name=path.rsplit('/',1)[-1].split(';')[0].lower()
        m=dict(path=path,name=name,sha256=key,size=len(raw),aliases=[path],multiplications=rows)
        modules.append(m);expanded_seen[key]=m;packed_seen[packed_hash]=m
        if any(x['constant'] is not None for x in rows):
            filename=key+'-'+name;(keep/filename).write_bytes(raw);m['candidate_file']=filename
        if number%50==0:
            progress=dict(processed=number,total_paths=len(paths),unique_x86_pe=len(modules),constant_sites=sum(x['constant'] is not None for m in modules for x in m['multiplications']))
            (EX/'progress.json').write_text(json.dumps(progress));print(progress,flush=True)
    cd.close();report=dict(source_iso=str(SOURCE),sha256=SOURCE_SHA,paths_considered=len(paths),unique_x86_pe=len(modules),modules=modules,failures=failures,
        limits='Static executable-section inventory may include unrecognized embedded data. Local register constants do not cross any known direct entry. Full CFG/flags/relocation validation required before approval. Bounded sequence search (depth 5, 24 representatives) does not prove global optimality.')
    (EX/'inventory.json').write_text(json.dumps(report,indent=2)+'\n');print('Full CD inventory complete',len(paths),len(modules),'failures',len(failures),flush=True)


if __name__=='__main__':main()
