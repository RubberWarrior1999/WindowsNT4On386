from v56_common import *

def main():
    source=(ROOT/'paint_diagnostic_r2_v56.c').read_text();old='PAINTSTRUCT ps;RECT r,clip;';assert old in source
    source=source.replace(old,'PAINTSTRUCT ps;RECT r,clip;r.left=r.top=r.right=r.bottom=0;clip=r;')
    put(ROOT/'paint_diagnostic_r3_v56.c',source.encode())
    s=(ROOT/'build_paint_diagnostic_r2_v56.py').read_text().replace('paint_diagnostic_r2_v56.c','paint_diagnostic_r3_v56.c').replace('paint-diagnostic-lab-r2','paint-diagnostic-lab-r3').replace('paint-diagnostic-build-r2.json','paint-diagnostic-build-r3.json').replace('paint-diagnostic-predeclared-r2.json','paint-diagnostic-predeclared-r3.json')
    put(ROOT/'build_paint_diagnostic_r3_v56.py',s.encode())
    emit('paint-diagnostic-rectangle-revision-r3.json',dict(prior_unexecuted_source_sha256=sha(ROOT/'paint_diagnostic_r2_v56.c'),
        revision='Initialize client/clip RECT before APIs so a failed diagnostic API cannot leave uninitialized coordinates to read',
        source_r2_never_executed=True,no_prior_result_changed=True))

if __name__=='__main__':main()
