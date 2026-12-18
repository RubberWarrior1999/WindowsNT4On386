"""Invisible Am386DX40 boot of the isolated v19 image."""
from pathlib import Path
import boot_86box_private_v14 as b
from headless_boot_v14 import summary
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':b.main(vm_dir=ROOT/'vm/static-v19-386',summary_fn=lambda data:summary(data,ROOT/'kernel-386-v19'))
