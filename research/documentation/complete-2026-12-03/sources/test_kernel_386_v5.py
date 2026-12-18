"""Original v4 semantic/guard tests, including both new installed NTDLL variants."""
from pathlib import Path
ROOT=Path(__file__).resolve().parent
source=(ROOT/'test_kernel_386_v4.py').read_text().replace('kernel-386-v4','kernel-386-v5')
exec(compile(source,str(ROOT/'test_kernel_386_v4.py'),'exec'),globals())
