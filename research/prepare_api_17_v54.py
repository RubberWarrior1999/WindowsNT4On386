"""Evaluate the independent second site without changing the failed first trial."""
from v54_common import *
from build_guest_v54 import build

def main():
    original=(ROOT/'DDRAW_api_trial_v54.c').read_text()
    text=original.replace('C:\\\\V54API.BIN','C:\\\\V54A17.BIN')
    text=text.replace('patch=base+0x1b14a','patch=base+0x1b17c')
    # The startup and sample checks keep the OTHER site canonical.
    text=text.replace('(base+0x1b17c)', '(base+0x1b14a)')
    text=text.replace('(base+0x1b17d)', '(base+0x1b14b)')
    text=text.replace('(base+0x1b17e)', '(base+0x1b14c)')
    # Keep field names in the journal compatible: code14 is the trial-site word,
    # code17 the untouched-other-site word. The protocol explicitly identifies them.
    assert text!=original and 'patch=base+0x1b17c;' in text
    assert 'V54A17.BIN' in text and 'V54API.BIN' not in text
    source=ROOT/'DDRAW_api_17_v54.c';put(source,text.encode())
    emit('api-17-build.json',build(source,OUT/'api-17-lab-r1'))
    protocol=read(OUT/'api-trial-predeclared.json')
    protocol.pop('other_site_1B17C_original')
    protocol.update(source_sha256=sha(source),site=0x1b17c,other_site_1B14A_original=True,
        obligation='First individual public-API effect/uncertainty for independent site 1B17C; not a retry of failed 1B14A trial',
        journal='V54A17.BIN',journal_code_fields=['trial-site 1B17C','untouched other-site 1B14A'],
        first_site_failed_AA_gate_preserved=True,
        second_boot_only_if_first_boot_passes_all_predeclared_gates=True)
    emit('api-17-predeclared.json',protocol)
    analyzer=(ROOT/'analyze_api_trial_v54.py').read_text()
    analyzer=analyzer.replace("'api-trial-predeclared.json'","'api-17-predeclared.json'")
    analyzer=analyzer.replace("'V54API.BIN'","'V54A17.BIN'")
    analyzer=analyzer.replace('0x1b14a','TEMP_SITE_54').replace('0x1b17c','0x1b14a').replace('TEMP_SITE_54','0x1b17c')
    analyzer=analyzer.replace("'DDRAW_api_trial_v54.c'","'DDRAW_api_17_v54.c'")
    analyzer=analyzer.replace("'api-trial-predeclared.json'","'api-17-predeclared.json'")
    analyzer=analyzer.replace('API 1B14A','API 1B17C')
    put(ROOT/'analyze_api_17_v54.py',analyzer.encode())
    print('Independent 1B17C API trial prepared with unchanged gates and untouched 1B14A',flush=True)

if __name__=='__main__':main()
