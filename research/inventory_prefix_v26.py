"""Full-CD size-prefix inventory, including NE code segments and DOS programs.

Inventory is not code identity or permission to patch. PE code defaults are
assumptions pending rooted-CS evidence; NE mode flags are retained explicitly.
"""
from boolean_v24 import *
from capstone import CS_MODE_16
import ctypes,hashlib,os
DEST=ROOT/'prefix-v26'
PREFIX={0x26,0x2e,0x36,0x3e,0x64,0x65,0x66,0x67,0xf0,0xf2,0xf3}
EXT={'EXE','EX_','DLL','DL_','SYS','SY_','DRV','DR_','ACM','AC_','CPL','CP_','SCR','SC_','OCX','OC_','FON','FO_','COM','CO_','BIN','386','38_','VXD','VX_','VBX','VB_','TSP','TS_'}

def code_ranges(data):
    ranges=[]
    if data[:2]!=b'MZ':return ('DOS-COM-inferred',[(0x100,0,len(data),16,'unproved COM code/data',0)])
    ne=int.from_bytes(data[0x3c:0x40],'little') if len(data)>=64 else 0;kind=data[ne:ne+4] if 0<ne<len(data)-4 else b''
    if kind==b'PE\0\0':
        p=pefile.PE(data=data)
        if p.FILE_HEADER.Machine!=0x14c:return 'PE-non-x86',[]
        for s in p.sections:
            if s.Characteristics&0x20000000:ranges.append((s.VirtualAddress,s.PointerToRawData,min(s.SizeOfRawData,max(0,len(data)-s.PointerToRawData)),32,s.Name.rstrip(bytes(1)).decode('latin1'),s.Characteristics))
        return 'PE32-x86',ranges
    if kind[:2]==b'NE':
        assert ne+64<=len(data);count=int.from_bytes(data[ne+0x1c:ne+0x1e],'little');table=ne+int.from_bytes(data[ne+0x22:ne+0x24],'little');align=int.from_bytes(data[ne+0x32:ne+0x34],'little');assert align<32 and table+8*count<=len(data)
        for n in range(count):
            off,size,flags,minimum=struct.unpack_from('<4H',data,table+8*n)
            if flags&1 or not off:continue
            if flags&8:continue # encoded/iterated segments need expansion, never decode encoded bytes as code
            fileoff=off<<align;size=size or 65536;assert fileoff+size<=len(data),(n,fileoff,size,len(data))
            mode=32 if flags&0x2000 else 16;ranges.append((0,fileoff,size,mode,f'NE segment {n+1}; SEG_32_BIT/discard-priority flag retained',flags))
        return 'NE',ranges
    if kind[:2] in [b'LE',b'LX']:return kind[:2].decode()+'-requires-object-mode-parser',[]
    header=int.from_bytes(data[8:10],'little')*16
    if 0<header<len(data):ranges.append((0,header,len(data)-header,16,'DOS MZ code/data mixture; mode switches unresolved',0))
    return 'DOS-MZ',ranges

def scan(data,name):
    fmt,ranges=code_ranges(data);rows=[];stats=collections.Counter();segs=[]
    for index,(base,off,size,mode,label,flags) in enumerate(ranges):
        md=Cs(CS_ARCH_X86,CS_MODE_32 if mode==32 else CS_MODE_16);md.skipdata=True;raw=data[off:off+size];segs.append(dict(index=index,base=base,file_offset=off,bytes=size,default_operand_bits=mode,default_address_bits=mode,label=label,flags=flags))
        for at,n,m,operands in md.disasm_lite(raw,base):
            if m=='.byte':continue
            body=raw[at-base:at-base+n];k=0
            while k<len(body) and body[k] in PREFIX:k+=1
            pre=body[:k]
            if 0x66 not in pre and 0x67 not in pre:continue
            stats['instructions_with_size_prefix']+=1;stats['operand_66_instances']+=pre.count(0x66);stats['address_67_instances']+=pre.count(0x67)
            word=any(x in operands for x in ['word ptr',' ax',' bx',' cx',' dx',' si',' di',' bp',' sp']) or operands.startswith(('ax','bx','cx','dx','si','di','bp','sp'))
            cls='data-move' if m.startswith('mov') else 'arithmetic' if m in ['add','sub','adc','sbb','inc','dec','neg','imul','mul','div','idiv'] else 'logical' if m in ['and','or','xor','not','test','cmp'] else 'shift-rotate' if m in ['shl','shr','sar','sal','rol','ror','rcl','rcr','shld','shrd'] else 'stack-control' if m.startswith(('push','pop','call','ret','jmp','loop','enter','leave','iret')) else 'string' if m.startswith(('rep','movs','stos','lods','scas','cmps','ins','outs')) else 'other-or-mandatory-prefix'
            stats[cls]+=1
            rows.append(dict(rva_or_segment_offset=at,file_offset=off+at-base,range_index=index,default_operand_bits=mode,effective_operand_attribute_bits=(48-mode if 0x66 in pre else mode),default_address_bits=mode,effective_address_bits=(48-mode if 0x67 in pre else mode),prefixes=pre.hex(),operand_66=0x66 in pre,address_67=0x67 in pre,duplicate_size_prefix=pre.count(0x66)>1 or pre.count(0x67)>1,bytes=body.hex(),mnemonic=m,operands=operands,classification=cls,code_identity_proved=False,mandatory_opcode_prefix_not_ruled_out=cls=='other-or-mandatory-prefix'))
    return dict(name=name,sha256=core.sha(data),format=fmt,ranges=segs,counts=dict(stats),instructions=rows,installed=False,limits='Raw executable-range decoding; embedded data, mode-switch thunks and NE discard-priority ambiguity are not approved code. Attribute widths are not the data width of byte/x87/SSE instructions. 66 and 67 remain distinct.')

def main():
    DEST.mkdir(exist_ok=True);reports=DEST/'inventory';reports.mkdir(exist_ok=True);cache=DEST/'binary-cache';cache.mkdir(exist_ok=True);cd=iso.pycdlib.PyCdlib();assert iso.digest(SOURCE)==SOURCE_SHA;cd.open(str(SOURCE));paths=[p for p in iso.inventory(cd,'iso_path') if p.rsplit('.',1)[-1].split(';')[0].upper() in EXT];decomp=ctypes.WinDLL('setupapi').SetupDecompressOrCopyFileW;decomp.argtypes=[ctypes.c_wchar_p,ctypes.c_wchar_p,ctypes.c_void_p];decomp.restype=ctypes.c_uint
    seen={};index=[];errors=[];counts=collections.Counter();formats=collections.Counter()
    for n,path in enumerate(paths,1):
        try:
            data=iso.extract(cd,path)
            if data[:4] in [b'MSCF',b'SZDD',b'KWAJ']:
                cab=DEST/'scratch.cab';out=DEST/'scratch.bin';cab.write_bytes(data);status=decomp(str(cab),str(out),None);assert status==0,(path,status);data=out.read_bytes()
            if data[:2]!=b'MZ' and path.rsplit('.',1)[-1].split(';')[0].upper() not in ['COM','CO_']:continue
            sha=core.sha(data)
            if sha in seen:index.append(dict(path=path,sha256=sha,duplicate_of=seen[sha]));continue
            seen[sha]=path;target=reports/(sha+'.json')
            if target.exists():r=json.loads(target.read_text());assert r['sha256']==sha
            else:
                r=scan(data,path);temp=target.with_suffix('.tmp');temp.write_text(json.dumps(r,indent=2)+'\n');os.replace(temp,target)
            # Normalize interpretation metadata separately from raw prefix
            # counts. 66 can be mandatory for later opcode maps, not an
            # ordinary width toggle. Duplicate size groups are not interpreted.
            if r.get('schema_revision',0)<2:
                for row in r['instructions']:
                    raw=bytes.fromhex(row['bytes']);k=0
                    while k<len(raw) and raw[k] in PREFIX:k+=1
                    opcode=raw[k:k+2];legacy_0f=opcode[:1]==b'\x0f' and len(opcode)>1 and opcode[1] in [0xa3,0xab,0xb3,0xbb,0xba,0xa4,0xa5,0xac,0xad,0xaf,0xb6,0xb7,0xbe,0xbf,0xbc,0xbd]
                    row['mandatory_opcode_prefix_not_ruled_out']=opcode[:1]==b'\x0f' and not legacy_0f or bool(opcode and 0xd8<=opcode[0]<=0xdf)
                    if row['duplicate_size_prefix']:row['effective_operand_attribute_bits']=None;row['effective_address_bits']=None
                r['schema_revision']=2;target.write_text(json.dumps(r,indent=2)+'\n')
            formats[r['format']]+=1;counts.update(r['counts']);index.append(dict(path=path,sha256=sha,format=r['format'],report=str(target),counts=r['counts']))
            # Keep exact binaries with prefixes for subsequent proof passes.
            if r['instructions'] and not (cache/(sha+'.bin')).exists():(cache/(sha+'.bin')).write_bytes(data)
        except Exception as e:errors.append(dict(path=path,error=repr(e)))
        if n%50==0:
            progress=dict(processed_paths=n,total_paths=len(paths),unique_executables=len(seen),formats=dict(formats),counts=dict(counts),errors=len(errors),complete=False);(DEST/'inventory-progress.json').write_text(json.dumps(progress,indent=2));print(n,len(seen),dict(formats),flush=True)
    cd.close();summary=dict(source=str(SOURCE),source_sha256=SOURCE_SHA,paths_considered=len(paths),unique_executables=len(seen),formats=dict(formats),counts=dict(counts),errors=errors,complete=True,installed=0)
    (DEST/'inventory-summary.json').write_text(json.dumps(summary,indent=2)+'\n');(DEST/'inventory-index.json').write_text(json.dumps(index,indent=2)+'\n');print(summary,flush=True)

if __name__=='__main__':main()
