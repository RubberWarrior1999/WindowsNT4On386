"""Validated FAT clone installer adapted only for the new DEC payload list."""
from pathlib import Path
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':
    source=(ROOT/'prepare_vm_v17.py').read_text()
    source=source.replace('v17','v18').replace('v16','v17')
    source=source.replace("'*.increment.json'","'*.decrement.json'")
    source=source.replace("['increment_module_paths']","['decrement_module_paths']")
    exec(compile(source,str(__file__)+' (DEC clone installer)','exec'),{'__file__':str(__file__),'__name__':'__main__'})
