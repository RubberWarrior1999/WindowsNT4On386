from v52_common import *
def main():
    source=ROOT/'analyze_alias_data_v52.py';text=source.read_text()
    replacements=[('GDI-alias-data386-r1','GDI-alias-data386-r2'),
      ("folder/'vm/boot-cd-classic.img'","OUT/'GDI-alias-data386-r1/vm/boot-cd-classic.img'"),
      ('0xc6 if i%5 in[2,4] else 0xc603','0xc644 if i%5 in[2,4] else 0x03d6'),
      ('words[6]+7','words[6]+6'),('GDI_alias_data_v52.c','GDI_alias_data_r2_v52.c'),
      ("emit('GDI-alias-data-analysis.json',result)","result['font_faces']=[raw[(512+n*32)*4:(512+n*32)*4+32].split(b'\\0')[0].decode('ascii')for n in range(3)]\n    assert result['font_faces'][0]=='Lucida Sans Unicode'\n    emit('GDI-alias-data-r2-analysis.json',result)")]
    for a,b in replacements:assert text.count(a)>=1,a;text=text.replace(a,b)
    put(ROOT/'analyze_alias_data_r2_v52.py',text.encode())
if __name__=='__main__':main()
