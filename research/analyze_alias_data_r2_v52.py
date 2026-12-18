"""Independently compare raw DIB pixels and separate input-byte changes from execution."""
from v52_common import *
from inspect_installed_boot import FAT16
def main():
    folder=OUT/'GDI-alias-data386-r2';runtime=read(OUT/'GDI-alias-data386-r2-result.json')
    assert not(OUT/'active-vm.lock').exists(),'Only closed own disks are read'
    assert runtime['diagnostic_completed'] and runtime['final_state'][2]==0x43b0d00d
    fs=FAT16(OUT/'GDI-alias-data386-r1/vm/boot-cd-classic.img')
    try:pixels=fs.content('/V52PIX.BIN')
    finally:fs.close()
    put(folder/'V52PIX.BIN',pixels)
    raw=(folder/'V52ALI.BIN').read_bytes();words=struct.unpack('<4096I',raw)
    assert words[0]==0x52adda7a and words[1]==15 and words[2]==0 and words[3]==0x52add00d
    assert len(pixels)==15*16384*4
    rows=[];fonts=[]
    for i in range(15):
        w=words[64+i*16:64+(i+1)*16];frame=pixels[i*65536:(i+1)*65536];data=struct.unpack('<16384I',frame)
        h=2166136261
        for x in data:h=((h^x)*16777619)&0xffffffff
        assert h==w[7] and sum(x!=0xffffff for x in data)==w[8]
        assert w[0]==i//5 and w[1]==i%5 and w[2]==(i%5>=2)
        assert w[4]==(0xc644 if i%5 in[2,4] else 0x03d6) and w[5]==1
        rows.append(dict(font_index=w[0],test=w[1],arm=w[2],input_pointer=w[3],WCHAR=w[4],returned=w[5],
          last_error=w[6],pixel_FNV1a=h,changed_pixels=w[8],stock_font=w[9],pixel_sha256=hashlib.sha256(frame).hexdigest()))
    for font in range(3):
        frames=[pixels[(font*5+t)*65536:(font*5+t+1)*65536]for t in range(5)]
        assert frames[0]==frames[1]==frames[3]
        assert frames[2]==frames[4]
        assert rows[font*5]['input_pointer']==rows[font*5+2]['input_pointer']==words[6]+6
        different=sum(a!=b for a,b in zip(struct.unpack('<16384I',frames[0]),struct.unpack('<16384I',frames[2])))
        fonts.append(dict(font_index=font,old_alias_equals_copied_old=True,new_alias_equals_copied_new=True,
          new_execution_with_old_copied_data_equals_old_execution=True,old_vs_new_alias_different_pixels=different,
          old_vs_new_same_logical_input_pixel_mismatch=False))
    observed=any(f['old_vs_new_alias_different_pixels']for f in fonts)
    result=dict(passed=True,fixture_completed=True,rows=rows,fonts=fonts,source_sha256=sha(ROOT/'GDI_alias_data_r2_v52.c'),
      journal_sha256=sha(folder/'V52ALI.BIN'),pixel_file_sha256=sha(folder/'V52PIX.BIN'),
      actual_code_data_alias_observed=True,pixel_difference_observed=observed,
      input_text_itself_changes=True,arithmetic_execution_regression_with_equal_logical_input=False,
      interpretation='The code pointer is an actual accepted PolyTextOutW input, and the patch changes its WCHAR. Equal logical input still renders identically. Unrestricted code-as-data preservation therefore cannot be inferred from register equivalence.',
      not_a_generic_checksum_observer=True,not_a_faulting_or_invalid_pointer=True,
      canonical_GDI_replaced=False,system_admission=False,
      needs_contract_decision='The existing profile requires code/data alias closure. A general in-place replacement needs an established exclusion or an explicit allowed relation for this alias; this fixture does not supply either.')
    result['font_faces']=[raw[(512+n*32)*4:(512+n*32)*4+32].split(b'\0')[0].decode('ascii')for n in range(3)]
    assert result['font_faces'][0]=='Lucida Sans Unicode'
    emit('GDI-alias-data-r2-analysis.json',result)
    print(json.dumps(dict(passed=True,pixel_difference_observed=observed,fonts=fonts)),flush=True)
if __name__=='__main__':main()
