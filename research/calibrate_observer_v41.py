"""Fresh per-executable PIT and actual-model qualification, including opcode debit."""
from v41_common import *
import calibrate_direct_cpu_v40 as d,calibrate_selector_clock_v40 as c
import inspect

def main():
    assert (OUT/'observer/manifest.json').exists()
    d.OUT=OUT;d.LAB=OUT/'clock-calibration-direct-model';c.OUT=OUT
    original=inspect.getsource(c.main)
    text=original.replace("enumerate([begin,end,missing])","enumerate([begin,end,missing]+[i.address+0x10000 for i in instructions(raw) if begin<=i.address+0x10000<end and i.mnemonic in ['add','dec','jne']])")
    assert text!=original
    text=text.replace("events=trace['events'];assert", "all_events=trace['events'];events=[e for e in all_events if e['id']<3];assert")
    scope=dict(c.__dict__,OUT=OUT);exec(compile(text,'<v41 PIT and opcode-debit calibration>','exec'),scope);new_main=scope['main']
    # d.main obtains source through inspect; keep the adapted definition in a file.
    module_path=OUT/'calibration_main.py';put(module_path,text.encode())
    import importlib.util
    spec=importlib.util.spec_from_file_location('v41_calibration_main',module_path);module=importlib.util.module_from_spec(spec);module.__dict__.update(scope);exec(compile(text,str(module_path),'exec'),module.__dict__)
    d.c=module;d.main()
    result=read(d.LAB/'result.json');checks=[]
    for row in result['rows']:
        events=[e for e in row['trace']['events'] if e['id']>=3]
        assert len(events)==30000 and all(e['retired'] and e['opcode_cycles']>=0 for e in events)
        debit=sum(e['opcode_cycles'] for e in events);elapsed=row['cycles']
        assert abs(debit-elapsed)<max(250,elapsed*.02),(debit,elapsed)
        checks.append(dict(CPU=row['CPU']['name'],loop_instructions=len(events),opcode_debit=debit,inclusive_model_cycles=elapsed,PIT_inclusive_cycles=row['PIT_cycles_including_clock_edges'],difference=elapsed-debit,passed=True))
    emit('opcode-debit-calibration.json',dict(rows=checks,passed=True,scope='register-only loop, not a proof that interrupt/fetch overhead is included in exclusive opcode debit',exe_sha256=sha(OUT/'observer/86Box.exe')))
if __name__=='__main__':main()
