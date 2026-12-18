"""Build a separate boot-bisection image; never replace release candidates."""
from pathlib import Path
import sys,json,hashlib
from kernel_386_v14 import OUT,sha
from static_386_pe import Image
ROOT=Path(__file__).resolve().parent

def main():
    kind=sys.argv[1];assert kind in ['original-direct','original-windows','original-kernel-sites','original-graphics','original-all-native']
    if kind in ['original-graphics','original-all-native']:
        folder=OUT/'diagnostics'/kind;folder.mkdir(parents=True,exist_ok=True)
        names=['win32k.sys','vga.dll'] if kind=='original-graphics' else [p.name.removesuffix('.static.json') for p in OUT.glob('*.static.json') if json.loads(p.read_text())['guest_path']]
        for name in names:
            m=json.loads((OUT/(name+'.static.json')).read_text());payload=(OUT/'source'/name).read_bytes()
            (folder/name).write_bytes(payload)
            (folder/(name+'.static.json')).write_text(json.dumps({'guest_path':m['guest_path'],'output_sha256':sha(payload),'diagnostic_only':True,'variant':kind},indent=2)+'\n')
        print('Original native images copied into diagnostic folder',names,flush=True);return
    name='ntoskrnl.exe';m=json.loads((OUT/(name+'.static.json')).read_text())
    image=Image((OUT/name).read_bytes());source=Image((OUT/'source'/name).read_bytes());ranges=[]
    if kind in ['original-direct','original-kernel-sites']:
        for x in m['direct_optimizations']:
            ranges.append((x['rva'],len(bytes.fromhex(x['old_bytes']))))
            ranges.extend((i['rva'],len(bytes.fromhex(i['old_bytes']))) for i in x['removed_dead_instructions'])
    if kind in ['original-windows','original-kernel-sites']:
        ranges.extend((w['start'],w['end']-w['start']) for w in m['windows'])
    for at,n in ranges:
        image.data[at:at+n]=source.data[at:at+n]
        for fix in list(image.relocs):
            if at<=fix<at+n:image.relocs.remove(fix)
        image.relocs.update(f for f in source.relocs if at<=f<at+n)
    output=image.finish();folder=OUT/'diagnostics'/kind;folder.mkdir(parents=True,exist_ok=True)
    (folder/name).write_bytes(output)
    meta={'guest_path':m['guest_path'],'output_sha256':sha(output),'diagnostic_only':True,'variant':kind,
          'restored_ranges':ranges,'baseline_candidate_sha256':m['output_sha256']}
    (folder/(name+'.static.json')).write_text(json.dumps(meta,indent=2)+'\n')
    print(kind,len(ranges),'restored ranges',sha(output),flush=True)
if __name__=='__main__':main()
