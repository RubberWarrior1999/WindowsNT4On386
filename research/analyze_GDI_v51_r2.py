from v51_common import *
source=(ROOT/'analyze_GDI_v51.py').read_text()
changes=[('range(9)','range(8)'),('range(3)','range(4)'),
 ("['noaccess-abort','guard-retry','readonly']","['noaccess-abort','guard-retry','readonly','invalid-HDC-abort']"),
 ('a[3]==5 and b[3]==4','a[3]==6 and b[3]==5'),
 ('len(cases)==9 and len(faults)==3','len(cases)==8 and len(faults)==4')]
for old,new in changes:
    assert source.count(old)==1,(old,source.count(old));source=source.replace(old,new)
put(OUT/'methods/analyze_GDI_v51_r2.py',source.encode())
exec(compile(source,'<GDI r4 fixture schema>','exec'),dict(__name__='__main__'))
