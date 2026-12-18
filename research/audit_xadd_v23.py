"""Full-CD native XADD candidates; never bypass unknown ring-0 COW checks."""
from equivalent_encoding_v23 import *
from arithmetic_lite_v23 import decode_lite
from dead_register_bits_v23 import proof as dead_bits
from imul_synthesis_v23 import EX
import ctypes
ENC=OUT/'encodings'


def kernel_image(p,name):
    imports={x.dll.decode('ascii','replace').lower() for x in getattr(p,'DIRECTORY_ENTRY_IMPORT',[])}
    return name.endswith(('.sys','.sy_')) or name.lower().startswith('hal') and name.endswith(('.dll','.dl_')) or bool(imports&{'ntoskrnl.exe','hal.dll','win32k.sys'}) or name in ['vga.dll','vga.dl_'] or p.OPTIONAL_HEADER.ImageBase>=0x80000000


def static_kernel_ram(p,i):
    o=i.operands[0]
    if o.type!=X86_OP_MEM or o.mem.base or o.mem.index or o.mem.segment:return False
    rva=(o.mem.disp-p.OPTIONAL_HEADER.ImageBase)&0xffffffff
    s=next((s for s in p.sections if s.VirtualAddress<=rva and rva+o.size<=s.VirtualAddress+max(s.SizeOfRawData,s.Misc_VirtualSize)),None)
    return bool(s and s.Characteristics&0x80000000 and s.Characteristics&0x08000000 and not any(a<rva+o.size and b>rva for a,b,k in __import__('static_386_plan').metadata_ranges(p)))


def main():
    ENC.mkdir(exist_ok=True);catalog=json.loads((EX/'inventory.json').read_text());cd=iso.pycdlib.PyCdlib();cd.open(str(SOURCE));fs=ctypes.WinDLL('setupapi').SetupDecompressOrCopyFileW
    fs.argtypes=[ctypes.c_wchar_p,ctypes.c_wchar_p,ctypes.c_void_p];fs.restype=ctypes.c_uint;sites=[];modules=0;scanned=0
    for m in catalog['modules']:
        scanned+=1;file=EX/'pe-candidates'/m.get('candidate_file','missing')
        if file.is_file():data=file.read_bytes()
        else:
            data=iso.extract(cd,m['path'])
            if data[:4] in [b'MSCF',b'SZDD']:
                (ENC/'scratch.cab').write_bytes(data);status=fs(str(ENC/'scratch.cab'),str(ENC/'scratch.bin'),None);assert status==0;data=(ENC/'scratch.bin').read_bytes()
        assert core.sha(data)==m['sha256']
        if b'\x0f\xc0' not in data and b'\x0f\xc1' not in data:continue
        p,d,protected,reach=decode_lite(data);found=[];kernel=kernel_image(p,m['name'])
        for at,(size,mnemonic,operands) in d.ins.items():
            if mnemonic.removeprefix('lock ')!='xadd':continue
            i=d[at];source=i.reg_name(i.operands[-1].reg);raw=bytes(i.bytes);reasons=[]
            same=i.operands[0].type==X86_OP_REG and i.operands[0].reg==i.operands[-1].reg
            proof=dict(safe=True,reason='Aliased register XADD has the same final register as ADD.') if same else dead_bits(d,at+i.size,source)
            if not proof['safe']:reasons.append('old_source_bits_live_or_exposed_to_fault')
            if at not in reach:reasons.append('not_rooted_code')
            if source in ['esp','sp']:reasons.append('stack_output_requires_special_review')
            if kernel and i.operands[0].type==X86_OP_MEM and not static_kernel_ram(p,i):reasons.append('kernel_memory_permissions_COW_or_MMIO_not_proved')
            if kernel:reasons.append('kernel_raw_native_copy_or_new_driver_needs_original-site_integration_review')
            options=[r for r in xadd_to_add(raw,True) if r['size']==len(raw)]
            nonprefix=[r for r in options if not r['added_redundant_segment_prefix']]
            if not options:reasons.append('no_exact_size_encoding')
            candidate=dict(module=m['name'],path=m['path'],aliases=m['aliases'],sha256=m['sha256'],rva=at,bytes=raw.hex(),asm=mnemonic+' '+operands,source_register=source,
                kernel=kernel,dead_output_proof=proof,options=options,status='candidate_static' if not reasons else 'rejected',reasons=reasons,
                redundant_prefix_decode_measurement_required=bool(options and not nonprefix),
                context=[dict(rva=a,asm=mm+' '+oo) for a,(n,mm,oo) in sorted(d.ins.items()) if at-18<=a<=at+30])
            if options:candidate['selected']=min(options,key=lambda r:(r['added_redundant_segment_prefix'],not r['explicit_zero_displacement'],r['bytes']))
            found.append(candidate)
        if found:
            modules+=1;sites+=found
            file=ENC/(m['sha256']+'-'+m['name']);file.write_bytes(data)
        if scanned%100==0:print('XADD audit',scanned,'PEs;',len(sites),'sites',sum(r['status']=='candidate_static' for r in sites),'user candidates',flush=True)
    cd.close();result=dict(source_iso=str(SOURCE),source_sha256=SOURCE_SHA,unique_pe_scanned=scanned,modules_with_xadd=modules,sites=sites,
        candidates=sum(r['status']=='candidate_static' for r in sites),
        limits='Static candidates require code-identity/default-CS review, final-byte tests, runtime initialization and actual COW tests. No unknown kernel pointer is assumed writable on a 386. Redundant segment prefixes are optional and require a measured net gain.')
    (ENC/'xadd-audit.json').write_text(json.dumps(result,indent=2)+'\n');print('Full-CD XADD audit complete',scanned,len(sites),result['candidates'],flush=True)


if __name__=='__main__':main()
