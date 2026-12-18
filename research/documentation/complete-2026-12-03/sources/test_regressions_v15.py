"""Run existing memory-manager and user/COW regressions against final v15."""
from pathlib import Path
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':
    for filename in ['test_static_memory_v14.py','test_user_regressions_v14.py']:
        p=ROOT/filename;source=p.read_text().replace('kernel-386-v14','kernel-386-v15')
        exec(compile(source,str(p)+' (v15 adaptation)','exec'),{'__file__':str(p),'__name__':'__main__'})
