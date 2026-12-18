"""Fresh checks of preserved INC and BSWAP code in the final v18 images."""
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':
    kind=sys.argv[1];assert kind in ['increment','bswap']
    if kind=='increment':
        source=(ROOT/'test_increment_v17.py').read_text()
        source=source.replace("OUT=ROOT/'kernel-386-v17'","OUT=ROOT/'kernel-386-v18'")
        source=source.replace('kernel-386-v17-increment-tests','kernel-386-v18-prior-increment-tests')
    else:
        source=(ROOT/'test_user_bswap_v14.py').read_text()
        source=source.replace("ROOT/'kernel-386-v14/user'","ROOT/'kernel-386-v18/user'")
        source=source.replace('kernel-386-v14-user-bswap-tests.json','kernel-386-v18-user-bswap-tests.json')
    exec(compile(source,str(__file__)+' ('+kind+' regression)','exec'),{'__file__':str(__file__),'__name__':'__main__'})
