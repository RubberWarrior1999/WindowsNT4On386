from v45_common import *
import runtime_component_v44 as previous,inspect

def main(cpu,rep):
    previous.OUT=OUT;previous.LAB=OUT/'interlocked-lab'
    config=inspect.getsource(previous.configure_calls).replace("OUT/'consumer-catalog.json'","REF/'consumer-catalog.json'").replace("OUT/'consumer-images'","REF/'consumer-images'")
    config_scope=dict(previous.__dict__,OUT=OUT,REF=REF);exec(config,config_scope);previous.configure_calls=config_scope['configure_calls']
    # Reuse the preparation logic, but names and publications are v45-only.
    oldprepare=previous.prepare;source=inspect.getsource(oldprepare).replace('-v44-','-v45-')
    scope=dict(previous.__dict__,OUT=OUT,emit=emit);exec(source,scope);previous.prepare=scope['prepare']
    run=inspect.getsource(previous.run).replace("OUT/'calibration-results-r2.json'","REF/'calibration-results-r2.json'").replace("OUT/'reader-qualification-r2.json'","REF/'reader-qualification-r2.json'").replace("OUT/'target-reader-qualification-r2.json'","REF/'target-reader-qualification-r2.json'").replace("OUT/'observer-r2/86Box.exe'","REF/'observer-r2/86Box.exe'").replace('performance-v44-','performance-v45-')
    scope=dict(previous.__dict__,OUT=OUT,REF=REF,emit=emit);exec(run,scope);scope['run'](cpu,rep)

if __name__=='__main__':main(sys.argv[1],sys.argv[2])
