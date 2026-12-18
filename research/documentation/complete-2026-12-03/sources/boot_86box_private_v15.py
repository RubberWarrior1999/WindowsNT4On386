"""Invisible v15 boot on a private desktop; no display or GUI interaction."""
from pathlib import Path
import boot_86box_private_v14 as b
from headless_boot_v14 import summary
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':b.main(vm_dir=ROOT/'vm/static-v15-386',summary_fn=lambda data:summary(data,ROOT/'kernel-386-v15'))
