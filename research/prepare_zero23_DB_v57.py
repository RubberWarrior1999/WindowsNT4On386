from v57_common import *

def main():
    assert read(OUT/'context-zero23-PIT/measurement/r1-analysis.json')['passed_integrity']
    s=(ROOT/'zero20_DB_ROM_v57.py').read_text().replace('context-zero20','context-zero23').replace('540 if version else 529','529')
    s=s.replace('0x9000079c','0x900007ac').replace('0x9000081c','0x90000800').replace('expected_context44','expected_context54').replace('expected_source7','expected_source0')
    s=s.replace('57d20001','57d30001').replace('57d2d00d','57d3d00d').replace('context44','context54').replace('source word7','source word0')
    put(ROOT/'zero23_DB_ROM_v57.py',s.encode())
    a=(ROOT/'analyze_zero20_DB_v57.py').read_text().replace('context-zero20','context-zero23').replace('57d2d00d','57d3d00d')
    a=a.replace('expected_context44','expected_context54').replace('expected_source7','expected_source0').replace("'field44'","'field54'").replace("'source7'","'source0'").replace('(0x44,s[','(0x54,s[')
    put(ROOT/'analyze_zero23_DB_v57.py',a.encode())
    c=(ROOT/'run_zero20_DB_v57.py').read_text().replace('context-zero20','context-zero23').replace('zero20-DB-resource','zero23-DB-resource').replace('zero20_DB_ROM','zero23_DB_ROM').replace('analyze_zero20_DB','analyze_zero23_DB')
    put(ROOT/'run_zero23_DB_v57.py',c.encode())
    frame=(ROOT/'audit_zero20_native_frame_v57.py').read_text().replace('context-zero20','context-zero23').replace('540','529')
    put(ROOT/'audit_zero23_native_frame_v57.py',frame.encode())
    emit('context-zero23/DB-derivation.json',dict(time_UTC=utcnow(),builder_sha256=sha(ROOT/'zero23_DB_ROM_v57.py'),analyzer_sha256=sha(ROOT/'analyze_zero23_DB_v57.py'),
        new_hypothesis='Same-size zero23 leaves first3overwritten fields zeroed, so watch newly omitted context54, sourced from saved word0, using exact current candidate bytes',
        watched_local=0x900007ac,edited_source=0x90000800,
        old_zero20_DB4cases_not_replayed_or_transferred_as_certificate=True,
        inherited_human_Zero20_labels_do_not_identify_the_new_scientific_payload=True,
        no_NT4_debug_handler_or_silicon_certificate=True,no_admission=True))
    print('New zero23 data-watch variant prepared:context54/source0, exact529B payload, old DB test not replayed',flush=True)

if __name__=='__main__':main()
