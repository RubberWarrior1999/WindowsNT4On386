from v52_common import *
from inspect_installed_boot import FAT16
def main():
    folder=OUT/'GDI-alias-data386-r1';runtime=read(OUT/'GDI-alias-data386-r1-result.json')
    assert not(OUT/'active-vm.lock').exists()and runtime['diagnostic_completed']
    fs=FAT16(folder/'vm/boot-cd-classic.img')
    try:pixels=fs.content('/V52PIX.BIN')
    finally:fs.close()
    put(folder/'V52PIX.BIN',pixels)
    w=struct.unpack('<4096I',(folder/'V52ALI.BIN').read_bytes());assert w[:4]==(0x52adda7a,15,6,0x52add00d)
    rows=[]
    for n in range(15):
        r=w[64+n*16:64+(n+1)*16];assert r[5]==(0 if n%5 in[0,2]else 1)
        rows.append(dict(font=r[0],test=r[1],pointer=r[3],WCHAR=r[4],returned=r[5],last_error=r[6],pixel_FNV1a=r[7]))
    emit('GDI-alias-data-r1-classification.json',dict(passed=False,completed=True,fixture_error=True,
      rows=rows,alias_pointer_is_odd=True,alias_calls_rejected_both_arms=6,copied_controls_accepted=9,
      candidate_counterexample=False,alignment_cause_requires_corrected_test=True,
      all_raw_outputs_preserved=True,source_sha256=sha(ROOT/'GDI_alias_data_v52.c'),
      journal_sha256=sha(folder/'V52ALI.BIN'),pixels_sha256=sha(folder/'V52PIX.BIN')))
    print('R1 preserved as an invalid applicability fixture, not a candidate rejection',flush=True)
if __name__=='__main__':main()
