"""Execute final LOCK DEC caller stubs using the established CPL3 harness."""
from pathlib import Path
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':
    source=(ROOT/'test_increment_v17.py').read_text()
    source=source.replace("OUT=ROOT/'kernel-386-v17'","OUT=ROOT/'kernel-386-v18'")
    source=source.replace("ROOT/'kernel-386-v16/user/kernel32.dll'","ROOT/'kernel-386-v17/user/kernel32.dll'")
    source=source.replace('get_data(0x5110,17)','get_data(0x5124,17)')
    source=source.replace('8b4c2404b801000000900fc10140c20400','8b4c2404b8ffffffff900fc10148c20400')
    source=source.replace("'*.increment.json'","'*.decrement.json'")
    source=source.replace('kernel-386-v17-increment-tests','kernel-386-v18-decrement-tests')
    exec(compile(source,str(__file__)+' (Decrement harness)','exec'),{'__file__':str(__file__),'__name__':'__main__'})
