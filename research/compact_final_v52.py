from v52_common import *
from storage_v52 import inventory,preflight
from storage_v50 import physical
import subprocess
def main():
    assert not(OUT/'active-vm.lock').exists();inventory('before-final-compaction')
    duplicate=OUT/'sources/advapi32.dll';reference=PREV/'sources/advapi32.dll'
    if duplicate.exists():
        digest=sha(reference);assert sha(duplicate)==digest and duplicate.resolve().is_relative_to(OUT.resolve())
        duplicate.unlink()
        emit('final-provider-reference.json',dict(retained=str(reference.relative_to(ROOT)),sha256=digest,
          redundant_new_copy_removed=True,unique_evidence_removed=False,protected_source_unchanged=True))
    lab=OUT/'DDRAW-interface-lab-r1';source=lab/'U43LAB.EXE';target=lab/'U40LOAD.EXE'
    digest=sha(source);assert sha(target)==digest;temporary=lab/'U40LOAD.EXE.dedup-link';assert not temporary.exists()
    os.link(source,temporary);os.replace(temporary,target);assert os.path.samefile(source,target)and sha(target)==digest
    path=OUT/'DDRAW-interface486-r1/reports/run/guest-ram.bin';preflight(path.stat().st_size)
    checksum=sha(path);before=physical(path)
    result=subprocess.run(['C:\\Windows\\System32\\compact.exe','/C','/I','/Q','/F',str(path)],capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW)
    assert result.returncode==0 and sha(path)==checksum
    emit('final-lossless-compaction.json',dict(passed=True,new_lab_binary_sha256=digest,new_lab_binaries_same_inode=True,
      capture=str(path.relative_to(ROOT)),capture_sha256=checksum,physical_before=before,physical_after=physical(path),
      full_decompressed_hash_verified=True,maximum_temporary_charge_bytes=path.stat().st_size,
      no_unique_evidence_removed=True))
    inventory('after-final-compaction')
if __name__=='__main__':main()
