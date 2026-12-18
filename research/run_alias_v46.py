"""Use the existing isolated NT4 harness with a new clone and new publications."""
from build_alias_v46 import *
import runtime_component_v44 as previous

def main(cpu, rep):
    previous.OUT=OUT; previous.LAB=OUT/'alias-lab'
    source=inspect.getsource(previous.configure_calls)
    source=source.replace("OUT/'consumer-catalog.json'", "REF/'consumer-catalog.json'").replace("OUT/'consumer-images'", "REF/'consumer-images'")
    scope=dict(previous.__dict__,OUT=OUT,REF=REF)
    exec(source,scope); previous.configure_calls=scope['configure_calls']
    source=inspect.getsource(previous.prepare).replace('-v44-', '-v46-')
    scope=dict(previous.__dict__,OUT=OUT,emit=emit)
    exec(source,scope); previous.prepare=scope['prepare']
    source=inspect.getsource(previous.run)
    for name in ['calibration-results-r2.json','reader-qualification-r2.json','target-reader-qualification-r2.json']:
        source=source.replace("OUT/'"+name+"'", "REF/'"+name+"'")
    source=source.replace("OUT/'observer-r2/86Box.exe'", "REF/'observer-r2/86Box.exe'").replace('performance-v44-', 'performance-v46-')
    scope=dict(previous.__dict__,OUT=OUT,REF=REF,emit=emit)
    exec(source,scope); scope['run'](cpu,rep)

if __name__=='__main__': main(sys.argv[1],sys.argv[2])
