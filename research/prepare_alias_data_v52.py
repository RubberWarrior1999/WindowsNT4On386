"""One new applicability test: code bytes passed as valid PolyTextOutW data."""
from v52_common import *
import build_guest_v50 as builder

def main():
    builder.OUT=OUT;builder.PREV=ROOT/'performance-v49'
    record=builder.build(ROOT/'GDI_alias_data_v52.c',OUT/'GDI-alias-data-lab-r1')
    emit('GDI-alias-data-build.json',record)
    emit('GDI-alias-data-files.json',[read(PREV/'GDI-alias-files.json')[0]])
    source=ROOT/'run_guest_v51_r9.py';text=source.read_text()
    replacements=[('from v51_common import *','from v52_common import *'),
      ('    from storage_v51 import lower_own_priority\n    lower_own_priority()\n',''),
      ("source = PREV/'directdraw-s3-386-r1/vm'","source = ROOT/'performance-v50/directdraw-s3-386-r1/vm'"),
      ('from storage_v51 import preflight,sparse_estimate,sparse_clone','from storage_vm_v52 import preflight,sparse_estimate,sparse_clone'),
      ("(PREV/'display-source'/name)","(ROOT/'performance-v50/display-source'/name)"),
      ("exe = PREV/'observer-r1/86Box.exe'","exe = ROOT/'performance-v50/observer-r1/86Box.exe'"),
      ("        lock.unlink()","        lock.unlink()"),
      ("old=4,new=1","old=value['value'],new=1"),
      ("'Only private v51 images may be reused'","'Only private v52 images may be reused'"),
      ("assert not folder.exists() or", "assert not(PREV/'active-vm.lock').exists(), 'Previous own VM must be closed'\n    assert not folder.exists() or")]
    for old,new in replacements:
        assert text.count(old)==1,(old,text.count(old));text=text.replace(old,new)
    put(ROOT/'run_guest_v52_r1.py',text.encode())
    emit('GDI-alias-data-predeclared.json',dict(obligation='Resolve a real data-code alias through PolyTextOutW, not a checksum observer',
      source_sha256=sha(ROOT/'GDI_alias_data_v52.c'),runner_sha256=sha(ROOT/'run_guest_v52_r1.py'),
      loader_fixture='Retained private G51OLD.DLL alias; canonical GDI32 never replaced',
      window_pointer_offset=7,old_WCHAR=0xc603,new_WCHAR=0x00c6,nCount=1,
      tests=['old + code pointer','old + copied old character','new + same code pointer','new + copied old character','new + copied new character'],
      fonts=['SYSTEM_FONT','ANSI_VAR_FONT','DEFAULT_GUI_FONT'],
      acceptance='All calls complete; code pointer and corresponding copied data agree byte-for-byte in pixels; compare old and new code-pointer output. No mismatch is presumed.',
      timing=False,one_new_sparse_VM=True,trace=False,maximum_RAM_capture_bytes=33554432,
      normal_host_priority=True,system_integration=False))
    print('GDI code-data applicability fixture ready',flush=True)

if __name__=='__main__':main()
