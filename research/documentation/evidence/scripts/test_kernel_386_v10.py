"""All existing v9 instruction/module/paging guards, on the v10 kernels."""
from pathlib import Path
ROOT=Path(__file__).resolve().parent
source=(ROOT/'test_kernel_386_v9.py').read_text().replace('kernel-386-v9','kernel-386-v10')
# v9 executes the v8 suite by reading that file and replacing v8 output paths.
source=source.replace(".replace('kernel-386-v8','kernel-386-v9')", ".replace('kernel-386-v8','kernel-386-v10')")
exec(compile(source,str(ROOT/'test_kernel_386_v9.py'),'exec'),globals())
