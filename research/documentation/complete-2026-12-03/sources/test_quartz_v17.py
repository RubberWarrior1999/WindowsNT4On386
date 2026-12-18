"""Recheck all 20 existing QUARTZ BSWAP sites after its Increment extension."""
from pathlib import Path
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':
    source=(ROOT/'test_user_bswap_v14.py').read_text()
    source=source.replace("ROOT/'kernel-386-v14/user'","ROOT/'kernel-386-v17/user'")
    source=source.replace('kernel-386-v14-user-bswap-tests.json','kernel-386-v17-user-bswap-tests.json')
    exec(compile(source,str(ROOT/'test_user_bswap_v14.py')+' (v17 regression)','exec'),{'__file__':str(__file__),'__name__':'__main__'})
