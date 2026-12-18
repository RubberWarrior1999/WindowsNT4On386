"""All five actual KERNEL32 functions remain covered against v11."""
from pathlib import Path
ROOT=Path(__file__).resolve().parent
source=(ROOT/'test_interlocked_v8.py').read_text().replace('kernel-386-v8','kernel-386-v11')
exec(compile(source,str(ROOT/'test_interlocked_v8.py'),'exec'),globals())
