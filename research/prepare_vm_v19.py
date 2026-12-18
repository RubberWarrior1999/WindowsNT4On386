"""Use the validated isolated FAT installer for the sole changed FAX binary."""
from pathlib import Path
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':
    text=(ROOT/'prepare_vm_v17.py').read_text().replace('v17','v19').replace('v16','v18')
    text=text.replace("'*.increment.json'","'*.exchangeadd.json'")
    text=text.replace("['increment_module_paths']","['exchangeadd_module_paths']")
    exec(compile(text,str(__file__)+' (FAX clone installer)','exec'),{'__file__':str(__file__),'__name__':'__main__'})
