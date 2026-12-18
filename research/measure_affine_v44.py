"""Fresh complete arithmetic-window measurements, without inheriting costs."""
from v44_common import *
import measure_native_v43 as previous,inspect
from calibrate_observer_v44 import setup

def main():
    catalog=read(OUT/'synthesis-catalog.json')['rows'];cases=[]
    for row in catalog:
        if row['existing_optimized_code']:continue
        alternatives=row['two_modes']['compact']+row['two_modes']['exact_length']
        for n,alt in enumerate(alternatives):
            cases.append((row['module']+'-'+hex(row['rva'])+'-'+str(n),row['old'],alt['new'],[]))
    assert len(cases)==5
    source=inspect.getsource(previous.main)
    start=source.index('    prefix=');end=source.index('    rows=',start)
    source=source[:start]+'    prefix=b""\n    cases='+repr(cases)+'\n'+source[end:]
    source=source.replace("'calibration-results.json'","'calibration-results-r2.json'").replace("'native-ring0'","'affine-ring0'").replace("'native-measurements'","'affine-measurements'").replace("'native-PIT-results.json'","'affine-PIT-results.json'")
    source=source.replace("b'30000 0 0 be\\n'","b'10000 0 0 b8\\n'")
    scope=dict(previous.__dict__,OUT=OUT,ROOT=ROOT,setup=setup,emit=emit,put=put,read=read)
    exec(compile(source,'<fresh v44 affine windows>','exec'),scope);scope['main']()

if __name__=='__main__':main()
