"""Verify actual blit pixels and bind the original depth guard to both CPUs."""
from v50_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from collections import Counter


def main():
    rows=[]
    for name in ['directdraw-vga386-r1','directdraw-vga486-r2','directdraw-s3-386-r1']:
        meta=read(OUT/(name+'-result.json'));folder=Path(meta['folder'])
        data=(folder/'V50DD.BIN').read_bytes()
        assert hashlib.sha256(data).hexdigest()==meta['journal_sha256']
        j=struct.unpack('<16384I',data)
        assert j[0]==0x5001da7a and j[2:4]==(0,0x5001d00d)
        records=[list(j[64+i*8:72+i*8])for i in range(j[1])]
        caps=next(r for r in records if r[0]==1)
        creates=[r for r in records if r[0]==4]
        assert [r[1]for r in creates]==[0,1,2]
        successes=[r for r in records if r[0]==24]
        failures=[r for r in records if 20<=r[0]<=24 and (r[5]&0x80000000 or r[0]==24 and r[6])]
        if 'vga' in name:
            assert caps[1]*caps[2]==4 and all(r[2]==0x887600de for r in creates)
            assert not successes
        else:
            assert caps[1]*caps[2]==8 and all(r[2]==0 for r in creates)
            assert len(successes)==24 and all(r[5:7]==[0,0]for r in successes)
            assert Counter(r[1]for r in successes)=={0:12,2:12}
            assert Counter(r[2]for r in successes)=={8:6,16:6,24:6,32:6}
            assert all(r[1]==1 for r in failures), 'Only hardware-only restrictions are expected here'
        report=read(folder/'reports/run/result.json')
        assert all(int(v,16)==0 for v in report['bugcheck'])
        rows.append(dict(cohort=name,CPU=meta['CPU'],journal_sha256=meta['journal_sha256'],
             BITSPIXEL=caps[1],PLANES=caps[2],dimensions=caps[3:5],mode_count=j[8],
             DirectDrawCreate=creates,verified_blits=successes,failed_surface_stages=failures,
             zero_pixel_mismatches=all(r[6]==0 for r in successes),
             system_candidate_integrated=False))
    source=REF/'consumer-images/ddraw.dll';image=pe(source.read_bytes())
    assert image.get_data(0x5428,5).hex()=='b8de007688'
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    guard=[dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)
           for i in md.disasm(image.get_data(0x538b,0x43),0x538b)]
    assert any(i['asm']=='cmp ebx, 8' for i in guard)
    headers=ROOT.parent/'86box-ezra-local/deps/ucrt64/include/ddraw.h'
    text=headers.read_text(errors='replace')
    assert '#define DDERR_NODIRECTDRAWSUPPORT' in text and 'MAKE_DDHRESULT( 222 )' in text
    # Original DDRAW is identical on all three private system disks. The CPU
    # control uses native 486 execution; it is not a clean vendor OS install.
    from inspect_installed_boot import FAT16
    module_hashes=[]
    for row in rows:
        disk=OUT/row['cohort']/'vm/disk-cas-lab.img';fs=FAT16(disk)
        try:digest=hashlib.sha256(fs.content('/WINNT/SYSTEM32/DDRAW.DLL')).hexdigest()
        finally:fs.close()
        assert digest==sha(source)
        module_hashes.append(dict(cohort=row['cohort'],DDRAW_sha256=digest))
    emit('DirectDraw-analysis.json',dict(passed=True,root_cause='Display depth 4bpp fails the DDRAW minimum-depth guard before processing the requested device GUID.',
         error_name='DDERR_NODIRECTDRAWSUPPORT',HRESULT='0x887600de',
         source_sha256=sha(source),guard=guard,header_source_sha256=sha(headers),
         cohorts=rows,module_hashes=module_hashes,
         reference_scope='Matched VGA/depth and DDRAW image on native 486 routes, plus same-CPU S3 intervention. Shared historical kernel/other optimizations remain; not an untouched-vendor-install certification.',
         hardware_only_surface_failures_retained=True,blit_records_verified=24,
         v49_failed_initialization_not_counted_as_graphical_success=True,
         driver_change_only_in_private_experimental_copies=True))
    print('DirectDraw root cause verified: VGA 4bpp fails on 386 and native 486; S3 8bpp verifies 24 pixel-exact blits',flush=True)


if __name__=='__main__':main()
