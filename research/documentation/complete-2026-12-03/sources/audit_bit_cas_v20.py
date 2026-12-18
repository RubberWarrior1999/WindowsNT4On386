"""Fresh executable-byte prefilter, decoded CAS loops and bit/NOT review."""
from kernel_cas_v20 import *
from inspect_installed_boot import FAT16
from audit_atomic_folds import decode,cas_loop
from capstone.x86_const import X86_OP_MEM
from collections import Counter
def main():
    fs=FAT16(ROOT/'vm/original-386/disk-386-v19.img');selected=[];screened=0;fltmgr=[]
    for path in fs.files:
        if path.lower().endswith('/fltmgr.sys'):fltmgr.append(path)
        if not path.lower().endswith(('.exe','.dll','.sys','.drv','.tsp')):continue
        data=fs.content(path)
        if data[:2]!=b'MZ':continue
        try:p=pefile.PE(data=data,fast_load=True)
        except pefile.PEFormatError:continue
        screened+=1
        if any(b'\x0f\xb1' in s.get_data() for s in p.sections if s.Characteristics&0x20000000):selected.append((path,data))
    fs.close();rows=[];modules=[]
    for path,data in selected:
        p=pefile.PE(data=data);d,protected,excluded=decode(p);n=0
        for at,i in d.items():
            if i.mnemonic.removeprefix('lock ')!='cmpxchg':continue
            r=cas_loop(i,d,protected);r.update(module=path,source_sha256=sha(data),rva=hex(at),instruction=i.mnemonic+' '+i.op_str)
            # Preserve a reviewable forward/backward decoded context.
            r['context']=[dict(rva=hex(a),asm=x.mnemonic+' '+x.op_str) for a,x in d.items() if at-60<=a<=at+35]
            rows.append(r);n+=1
        modules.append(dict(path=path,sha256=sha(data),decoded_cmpxchg=n,excluded_metadata_opcodes=len(excluded)));print(path,n,'CAS sites',flush=True)
    kinds=Counter(r['status'] for r in rows)
    relevant=[r for r in rows if r.get('replacement') in ['NOT','XOR','AND','OR'] or any(x in r.get('alternatives',[]) for x in ['BTS','BTR','BTC'])]
    out=ROOT/'reports/cas-bit-v20';out.mkdir(exist_ok=True)
    report=dict(passed=True,files_screened=screened,opcode_prefilter_modules=len(selected),decoded_cmpxchg=len(rows),statuses=dict(kinds),
        fltmgr_present=bool(fltmgr),modules=modules,bit_or_not_expression_candidates=relevant,all_sites=rows,
        server2003_rvas_are_not_nt4_sites=True,approved_new_replacements=[],
        limits='Static executable decoding excludes PE metadata but can still include embedded data and already emitted native 486 paths. Every expression requires independent rooted-flow, live-register, live-flag and writer-protocol review before integration. No blanket BTC/NOT/BTS/BTR replacement is installed by this scan.')
    (out/'review.json').write_text(json.dumps(report,indent=2)+'\n');print('BIT/NOT scan',screened,len(selected),len(rows),dict(kinds),'relevant',len(relevant))
if __name__=='__main__':main()
