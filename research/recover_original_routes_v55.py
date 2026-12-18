"""Read retained original payload extents in v25 ISO; match historical full hashes."""
from v55_common import *
import io
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM

def main():
    budget(10_000_000)
    iso=ROOT.parent/'Windows NT 4.0 - 386 v25 boolean contexts experimental.iso'
    expected_iso='09288cce5a0bb1740696f112a55bfe95eb7682df040ebeb06170c07365ec0606'
    source=read(ROOT/'documentation/catalog/iso-inventory.json')[0]
    original=read(ROOT/'reports/nt4alive-core-manifest.json')
    wanted={Path(r['path']).name.lower():r for r in original if Path(r['path']).name.lower() in ['kernel32.dl_','hal.dl_','ntdll.dll']}
    found={};rows=[]
    with iso.open('rb') as f:
        for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
            row=source['payloads'][name];f.seek(row['iso_extent']*2048);raw=f.read(row['size_bytes'])
            assert hashlib.sha256(raw).hexdigest()==row['sha256']
            target=OUT/'original-sources'/name;put(target,raw);found[name]=str(target.relative_to(ROOT))
            rows.append(dict(module=name,source_extent=row['iso_extent'],bytes=len(raw),sha256=row['sha256'],
                path=str(target.relative_to(ROOT)),method='Historical source payload extent retained byte-for-byte in append-only ISO'))
        digest=hashlib.sha256();position=0;candidates=0
        while chunk:=f.read(0):pass  # No file-position assumptions from earlier payload reads.
        while position<iso.stat().st_size:
            f.seek(position);chunk=f.read(8*1024*1024);digest.update(chunk)
            for offset in range(0,len(chunk),2048):
                if chunk[offset:offset+2]!=b'MZ':continue
                candidates+=1;at=position+offset
                for name,row in list(wanted.items()):
                    f.seek(at);raw=f.read(row['size'])
                    if hashlib.sha256(raw).hexdigest()!=row['sha256']:continue
                    output=name.replace('.dl_','.dll');target=OUT/'original-sources'/output;put(target,raw)
                    found[output]=str(target.relative_to(ROOT));rows.append(dict(module=output,
                        source_extent=at//2048,bytes=len(raw),sha256=row['sha256'],path=str(target.relative_to(ROOT)),
                        method='Sector-aligned retained original payload; full historical module hash matched'))
                    wanted.pop(name)
            position+=len(chunk)
    assert digest.hexdigest()==expected_iso
    emit('original-route-source-recovery.json',dict(passed=True,source_ISO=str(iso),source_ISO_sha256=expected_iso,
        original_source_media=source['filename'],original_source_media_sha256=source['sha256'],
        artifacts=rows,unrecovered=list(wanted),sector_aligned_MZ_candidates=candidates,
        no_original_ISO_or_disk_restored=True,no_existing_file_changed=True,
        provenance='Matches preserved NT4ALIVE source payload hashes; no new vendor-authenticity claim'))
    # Native fallback bodies versus adaptations: classify by bytes, not labels.
    original_kernel=pe((ROOT/found['ntoskrnl.exe']).read_bytes())
    installed=pe((REF/'sources/ntoskrnl.exe').read_bytes());comparisons=[]
    for label,start,end in [('SList-pop-native-UP',0x3e368,0x3e379),('SList-push-native-UP',0x3e37c,0x3e389),
        ('CompareExchange64-native-UP',0x3e3ec,0x3e41e),('AddLargeInteger-native-UP',0x3e428,0x3e459),
        ('Exfi386Increment-native-UP',0x3e38c,0x3e396),('Exfi386Decrement-native-UP',0x3e398,0x3e3a2)]:
        a=original_kernel.get_data(start,end-start);b=installed.get_data(start,end-start)
        comparisons.append(dict(route=label,start_RVA=start,end_RVA=end,original=a.hex(),installed_disk=b.hex(),
            byte_identical_to_original_NT4_source=a==b,introduced_by_adaptation=False if a==b else None))
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True
    base=original_kernel.OPTIONAL_HEADER.ImageBase
    targets={base+a for a in [0x3e320,0x3e344,0x3e3d0,0x3e368,0x3e37c,0x3e3ec]};refs=[]
    for section in original_kernel.sections:
        if not section.Characteristics&0x20000000:continue
        ops=[op for op in md.disasm(section.get_data(),section.VirtualAddress) if op.id]
        for i,op in enumerate(ops):
            if any(o.type==X86_OP_IMM and o.imm in targets or o.type==X86_OP_MEM and o.mem.disp in targets for o in op.operands):
                refs.append(dict(RVA=op.address,instruction=op.mnemonic+' '+op.op_str,
                    context=[dict(RVA=q.address,bytes=q.bytes.hex(),asm=q.mnemonic+' '+q.op_str) for q in ops[max(0,i-10):i+18]]))
    emit('native-fallback-origin.json',dict(original_kernel_sha256=sha(ROOT/found['ntoskrnl.exe']),
        installed_reference_sha256=sha(REF/'sources/ntoskrnl.exe'),comparisons=comparisons,
        original_initialization_references=refs,post_init_snapshot='post-init-Interlocked-snapshot.json',
        adaptation_routes=['I386StaticCpuCompatible','I386StaticPrepareWrite','Static kernel Interlocked trampolines',
            'KERNEL32 Exchange selected XCHG wrapper','KERNEL32 CompareExchange syscall bridge','General user #UD allowlist handler'],
        dynamic_execution_not_inferred_from_static_presence=True))
    print('Recovered exact original sources:',list(found),'unrecovered',list(wanted),
        '; native fallback bodies identical',sum(r['byte_identical_to_original_NT4_source'] for r in comparisons),'/',len(comparisons),flush=True)

if __name__=='__main__':main()
