"""Negative control: hardware execution breakpoint without RF suppression."""
from v44_common import *
import probe_RF_v44 as prior,inspect

def main():
    source=inspect.getsource(prior.main).replace('or dword ptr [esp],0x10000','and dword ptr [esp],0xfffeffff')
    source=source.replace('RF-ROM-r1','debug-control-r1').replace('RF-ROM-source.json','debug-control-source.json').replace('RF-model-regression.json','debug-control-regression.json')
    source=source.replace('RF suppresses first execution breakpoint; successful INC/DEC clears it, so second visit faults','RF starts clear: first execution must fault; handler disables DR7, so only one fault is expected')
    scope=dict(prior.__dict__,emit=emit,OUT=OUT);exec(compile(source,'<v44 RF-clear control>','exec'),scope);scope['main']()

if __name__=='__main__':main()
