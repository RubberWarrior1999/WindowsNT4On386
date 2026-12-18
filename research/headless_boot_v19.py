"""Invisible native 486 boot with disposable QEMU disk snapshots."""
from pathlib import Path
import sys
import headless_boot_v14 as b
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':
    label=sys.argv[1];seconds=int(sys.argv[2]) if len(sys.argv)>2 else 240
    assert label.replace('-','').isalnum();out=ROOT/'reports'/label;assert not out.exists();out.mkdir()
    old=b.summary;b.summary=lambda data:old(data,ROOT/'kernel-386-v19')
    b.VM=ROOT/'vm/static-v19-native486';b.qemu(out,seconds,disk_name='disk-386-v19.img')
