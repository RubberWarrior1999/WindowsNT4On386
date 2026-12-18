from v43_common import *
import measure_native_v43 as reference,inspect,re

def main():
    src=inspect.getsource(reference.main)
    src=src.replace("OUT/'native-ring0'","OUT/'native-ring0-exact-XCHG'").replace("OUT/'native-measurements'","OUT/'native-measurements-exact-XCHG'").replace("'native-PIT-results.json'","'native-PIT-exact-XCHG.json'")
    src,count=re.subn(r'    cases=\[.*?\]\n    rows=',"    cases=[('LOCK-XCHG-vs-disp0-exact','f08706','874600',[])]\n    rows=",src,flags=re.S);assert count==1
    scope=dict(reference.__dict__);exec(compile(src,'<v43 exact-size implicit-lock XCHG PIT experiment>','exec'),scope);scope['main']()

if __name__=='__main__':main()
