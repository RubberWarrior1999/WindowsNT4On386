"""Compress closed outputs losslessly and deduplicate only byte-identical new files."""
from v52_common import *
from storage_v52 import inventory,preflight
from storage_v50 import physical
import subprocess
def main():
    assert not(OUT/'active-vm.lock').exists()
    inventory('before-compaction-r2')
    pairs=[(PREV/'sources/advapi32.dll',OUT/'sources/advapi32.dll')]
    for lab in ['GDI-alias-data-lab-r1','GDI-alias-data-lab-r2']:
        pairs.append((OUT/lab/'U43LAB.EXE',OUT/lab/'U40LOAD.EXE'))
    dedup=[]
    for source,target in pairs:
        assert target.resolve().is_relative_to(OUT.resolve())and source.exists()and target.exists()
        digest=sha(source);assert sha(target)==digest
        old=target.stat();parent=source.stat()
        if source.is_relative_to(PREV):
            # Refer to the sealed file instead of creating a writable alias of
            # protected evidence. Only the verified, redundant new copy goes.
            target.unlink()
            assert sha(source)==digest
            dedup.append(dict(source=str(source.relative_to(ROOT)),removed_redundant_copy=str(target.relative_to(ROOT)),sha256=digest,
              method='sealed reference, no protected hardlink metadata changed',unique_evidence_removed=False))
            continue
        if(old.st_dev,old.st_ino)!=(parent.st_dev,parent.st_ino):
            temporary=target.with_name(target.name+'.dedup-link');assert not temporary.exists()
            os.link(source,temporary);os.replace(temporary,target)
        assert sha(target)==digest and os.path.samefile(source,target)
        dedup.append(dict(source=str(source.relative_to(ROOT)),target=str(target.relative_to(ROOT)),sha256=digest,
          previous_physical=physical(source),same_inode_verified=True,protected_source_bytes_not_modified=True))
    paths=[OUT/name/'reports/run/guest-ram.bin'for name in ['GDI-alias-data386-r1','GDI-alias-data386-r2']]
    paths += [OUT/name/'V52PIX.BIN'for name in ['GDI-alias-data386-r1','GDI-alias-data386-r2']]
    compressed=[]
    for path in paths:
        assert path.resolve().is_relative_to(OUT.resolve())and path.exists()
        preflight(path.stat().st_size)
        digest=sha(path);before=physical(path)
        result=subprocess.run(['C:\\Windows\\System32\\compact.exe','/C','/I','/Q','/F',str(path)],capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW)
        assert result.returncode==0,(str(path),result.stdout[-1000:],result.stderr[-1000:])
        assert sha(path)==digest
        compressed.append(dict(path=str(path.relative_to(ROOT)),sha256=digest,logical_bytes=path.stat().st_size,
          physical_before=before,physical_after=physical(path),decompressed_bytes_verified=True))
    emit('lossless-compaction.json',dict(passed=True,deduplication=dedup,compression=compressed,
      maximum_conservative_compression_temporary_bytes=max(p.stat().st_size for p in paths),
      no_evidence_deleted=True,no_protected_file_contents_changed=True))
    inventory('after-compaction')
    print('New evidence compressed and byte hashes verified; identical binaries hardlinked',flush=True)
if __name__=='__main__':main()
