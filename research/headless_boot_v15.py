"""Invisible QEMU 486 v15 check with disposable disk snapshots."""
from pathlib import Path
import sys
import headless_boot_v14 as b
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':
    label=sys.argv[1];seconds=int(sys.argv[2]) if len(sys.argv)>2 else 180
    assert label.replace('-','').isalnum();out=ROOT/'reports'/label;assert not out.exists();out.mkdir()
    original=b.summary;b.summary=lambda data:original(data,ROOT/'kernel-386-v15')
    b.VM=ROOT/'vm/static-v15-native486';b.qemu(out,seconds,disk_name='disk-386-v15.img')
