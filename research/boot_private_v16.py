"""Invisible Am386 boot on the same private-desktop harness as v15."""
from pathlib import Path
import boot_86box_private_v14 as b
from headless_boot_v14 import summary
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':b.main(vm_dir=ROOT/'vm/static-v16-386',summary_fn=lambda data:summary(data,ROOT/'kernel-386-v16'))
