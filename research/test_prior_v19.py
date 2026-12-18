"""Recheck all four preserved FAXSVC INC sites; other binaries are unchanged."""
from pathlib import Path
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':
    text=(ROOT/'test_increment_v17.py').read_text()
    text=text.replace("OUT=ROOT/'kernel-386-v17'","OUT=ROOT/'kernel-386-v19'")
    text=text.replace("glob('*.increment.json')","glob('faxsvc.exe.increment.json')")
    text=text.replace('kernel-386-v17-increment-tests','kernel-386-v19-prior-fax-inc-tests')
    exec(compile(text,str(__file__)+' (FAX INC regression)','exec'),{'__file__':str(__file__),'__name__':'__main__'})
