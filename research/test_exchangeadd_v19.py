"""Final ADD stubs: two args, complete flags, signed deltas, CPL3 fault retries."""
from pathlib import Path
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':
    text=(ROOT/'test_increment_v17.py').read_text()
    text=text.replace("OUT=ROOT/'kernel-386-v17'","OUT=ROOT/'kernel-386-v19'")
    text=text.replace("ROOT/'kernel-386-v16/user/kernel32.dll'","ROOT/'kernel-386-v18/user/kernel32.dll'")
    text=text.replace('get_data(0x5110,17)','get_data(0x5160,15)')
    text=text.replace('8b4c2404b801000000900fc10140c20400','8b4c24048b442408900fc101c20800')
    text=text.replace("'*.increment.json'","'*.exchangeadd.json'")
    text=text.replace('kernel-386-v17-increment-tests','kernel-386-v19-exchangeadd-tests')
    text=text.replace("flags=2|((seed*0x357)&0xcd5)|(0x200 if seed%2 else 0)","flags=2|((seed*0x357)&0xcd5)|(0x200 if seed%2 else 0)\n        delta=[0,1,0xffffffff,0x7fffffff,0x80000000,7,0xfffffff9,0x87654321][seed%8]")
    text=text.replace("put(u,STACK,dest);put(ref,STACK,dest)","put(u,STACK,dest);put(ref,STACK,dest);put(u,STACK+4,delta);put(ref,STACK+4,delta)")
    text=text.replace("if self.profile['admit']:a.pop('eax');b.pop('eax');a['flags']&=~1;b['flags']&=~1","if self.profile['admit']:a.pop('eax');b.pop('eax')")
    text=text.replace("for cold in [True,False]:f.trial(op,old,seed,cold);semantic+=1","for d in range(8):\n                            for cold in [True,False]:f.trial(op,old,seed*8+d,cold);semantic+=1")
    exec(compile(text,str(__file__)+' (ExchangeAdd harness)','exec'),{'__file__':str(__file__),'__name__':'__main__'})
