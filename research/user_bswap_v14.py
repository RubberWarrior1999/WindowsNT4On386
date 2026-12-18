"""Direct user-mode BSWAP alternatives with a per-image cached CPU selector.

No CLI, kernel calls or #UD. Cache initialization can race harmlessly: all
threads publish the same one-byte decision, using ordinary user COW writes.
"""
from pathlib import Path
import sys,json,struct,hashlib
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM
from static_386_pe import Image
from kernel_386_v14 import assemble,relative
OUT=ROOT/'kernel-386-v14';DEST=OUT/'user'
def add_cache_fixups(image,code,rva,cacheva):
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    for i in md.disasm(code,rva):
        if any(o.type==X86_OP_MEM and not o.mem.base and not o.mem.index and o.mem.disp==cacheva for o in i.operands):
            assert i.disp_size==4;image.relocs.add(i.address+i.disp_offset)
def build(plan):
    name=plan['name'];data=(OUT/'user-source'/name).read_bytes()
    assert hashlib.sha256(data).hexdigest()==plan['sha256']
    image=Image(data,nonpaged=False);p=image.pe;cache=image.alloc(b'\0',4);cacheva=image.base+cache
    source=(ROOT/'kernel-386-v13/ntoskrnl.exe.cpu-guards.asm').read_text();detector='detect_386:'+source.split('detect_386:',1)[1]
    init=image.reserve(0,16)
    asm=f'''pushad; call detect_386; test eax,eax; jz init_native;
    mov byte ptr [{cacheva}],1; jmp init_done;
    init_native: mov byte ptr [{cacheva}],2;
    init_done: popad; ret;
    {detector}'''
    code=assemble(asm,init);image.alloc(code,1);add_cache_fixups(image,code,init,cacheva)
    items={x['rva']:x for x in plan['items']};windows=[];operations=[];relocated={}
    for w in plan['windows']:
        for old in list(image.relocs):
            if w['start']<=old<w['end']:image.relocs.remove(old)
    for w in plan['windows']:
        start=image.reserve(0,16);code=bytearray();copies=[]
        for row in w['instructions']:
            at=start+len(code);old=row['rva'];original=bytes.fromhex(row['bytes'])
            if old in items:
                x=items[old];reg=x['dest_register'];assert reg!='esp'
                if reg in ['eax','ebx','ecx','edx']:
                    byte=reg[1];compat=f'xchg {byte}l,{byte}h; rol {reg},16; xchg {byte}l,{byte}h;'
                else:compat=f'push eax; mov eax,{reg}; xchg al,ah; rol eax,16; xchg al,ah; mov {reg},eax; pop eax;'
                body=f'''pushfd;
                select: cmp byte ptr [{cacheva}],1; je compatible; ja native;
                call {init}; jmp select;
                compatible: {compat} popfd; jmp done;
                native: popfd; .byte {','.join(str(v) for v in original)};
                done:'''
                b=assemble(body,at);add_cache_fixups(image,b,at,cacheva)
                md=Cs(CS_ARCH_X86,CS_MODE_32);native=next(i.address for i in md.disasm(b,at) if i.mnemonic=='bswap')
                operations.append({'rva':old,'reg':reg,'stub_rva':at,'stub_size':len(b),'native_rva':native,'asm':body})
            else:
                md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;i=next(md.disasm(original,old))
                if (i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL)) and i.operands[0].type==X86_OP_IMM:b=assemble(i.mnemonic+' '+hex(i.operands[0].imm&0xffffffff),at)
                else:
                    b=original
                    for fix in image.original_relocs:
                        if old<=fix<old+len(original):image.relocs.add(at+fix-old)
                    for offset in range(len(original)):relocated[old+offset]=at+offset
                copies.append({'original_rva':old,'new_rva':at,'original_bytes':original.hex(),'new_bytes':b.hex()})
            code.extend(b)
        code.extend(relative(0xe9,start+len(code),w['end']));assert image.alloc(code,1)==start
        patch=b'\xeb'+struct.pack('<b',w['short_island_rva']-w['start']-2) if 'short_island_rva' in w else relative(0xe9,w['start'],start)
        image.data[w['start']:w['end']]=patch+bytes([0x90])*(w['end']-w['start']-len(patch))
        windows.append(dict(w,trampoline_rva=start,trampoline_size=len(code),copied=copies))
    for w in windows:
        if 'island_for' in w:
            target=next(v['trampoline_rva'] for v in windows if v['start']==w['island_for']);at=w['island_rva'];image.data[at:at+5]=relative(0xe9,at,target)
    prefixes=image.lock_prefixes(relocated);output=image.finish();q=pefile.PE(data=output)
    oldimports={s.address:(d.dll.lower(),s.name) for d in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]) for s in d.imports}
    newimports={s.address:(d.dll.lower(),s.name) for d in getattr(q,'DIRECTORY_ENTRY_IMPORT',[]) for s in d.imports}
    assert oldimports==newimports
    assert len(operations)==len(items)
    report={'name':name,'guest_path':plan['guest_path'],'source_sha256':plan['sha256'],'output_sha256':hashlib.sha256(output).hexdigest(),
            'source_size':len(data),'output_size':len(output),'base':image.base,'cache_rva':cache,'initializer_rva':init,
            'operations':operations,'windows':windows,'lock_prefix_table':prefixes,'mode':'user','frequency_profiled':False,
            'scope':'Every admitted BSWAP in this image uses a cached hardware-family selector. Family 3 executes software byte reversal; 486+ executes BSWAP. No privileged instruction or #UD.'}
    DEST.mkdir(exist_ok=True);(DEST/name).write_bytes(output);(DEST/(name+'.user.json')).write_text(json.dumps(report,indent=2)+'\n')
    print(name,len(operations),'user BSWAP,',len(output)-len(data),'added bytes',flush=True)
    return report
def main():
    plans=json.loads((OUT/'user-bswap-plan.json').read_text());results=[];skipped=[]
    reviewed={'quartz.dll'}
    # Retire only our generated candidates, after verifying their recorded
    # hashes. Never delete sources or any installed VM file here.
    for old in DEST.glob('*.user.json'):
        previous=json.loads(old.read_text());name=previous['name']
        if name in reviewed:continue
        assert Path(name).name==name and old.name==name+'.user.json'
        binary=DEST/name
        if binary.exists():
            assert hashlib.sha256(binary.read_bytes()).hexdigest()==previous['output_sha256']
            retired=ROOT/'reports'/('v14-retired-'+name+'.json')
            retired.write_text(json.dumps(previous,indent=2)+'\n');binary.unlink()
        old.unlink()
    for m in plans['modules']:
        if not m['items']:skipped.append({'name':m['name'],'rejected':m['rejected'],'reason':'No admitted 32-bit BSWAP instructions.'});continue
        if m['name'] not in reviewed:
            skipped.append({'name':m['name'],'reason':'Code/data reachability not manually confirmed; original retained.'});continue
        if m['failed'] or m['rejected']:skipped.append({'name':m['name'],'reason':'Unresolved control-flow or unsupported candidate; original retained.'});continue
        results.append(build(m))
    (OUT/'user-build-report.json').write_text(json.dumps({'modules':[{'name':m['name'],'sites':len(m['operations'])} for m in results],
              'skipped':skipped,'frequency_profiled':False},indent=2)+'\n')
if __name__=='__main__':main()
