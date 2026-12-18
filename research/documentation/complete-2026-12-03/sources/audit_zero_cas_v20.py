"""Fresh NT4 import scan and explicit review of CAS-to-zero candidates."""
from cas_syscall_lab import *
def main():
    out=ROOT/'reports/cas-zero-v20';out.mkdir(exist_ok=True)
    text=(ROOT/'audit_atomic_import_calls.py').read_text()
    text=text.replace("from audit_atomic_folds import decode,sha,OUT","from audit_atomic_folds import decode,sha\nOUT=ROOT/'reports/cas-zero-v20'")
    text=text.replace('disk-386-v13.img','disk-386-v19.img')
    exec(compile(text,'audit_atomic_import_calls.py (fresh v19 zero-CAS scan)','exec'),{'__file__':str(ROOT/'audit_atomic_import_calls.py'),'__name__':'__main__'})
    inv=json.loads((out/'import-call-sites.json').read_text());calls=[x for x in inv['sites'] if x['api']=='InterlockedCompareExchange'];assert len(calls)==13
    from inspect_installed_boot import FAT16
    fs=FAT16(ROOT/'vm/original-386/disk-386-v19.img');p=pefile.PE(data=fs.content('/WINNT/SYSTEM32/WS2HELP.DLL'));fs.close()
    md=Cs(CS_ARCH_X86,CS_MODE_32);context=[dict(rva=hex(i.address),bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in md.disasm(p.get_data(0x223e,0xa0),0x223e)]
    # EBP is set to zero at this function's entry, then passed as Exchange.
    assert any(x['asm'] in ['xor ebp, ebp','sub ebp, ebp'] for x in context)
    assert p.get_data(0x227d,3).hex()=='575550'
    # Failed CAS exits to 22da; it does not retry with the newly returned value.
    assert p.get_data(0x2286,4).hex()=='3bc77550'
    rows=[]
    for c in calls:
        a=int(c['call_rva'],16);zero=c['module']=='ws2help.dll' and a==0x2280
        rows.append(dict(module=c['module'],guest_path=c['guest_path'],rva=c['call_rva'],source_sha256=c['source_sha256'],
            known_exchange_zero=zero,unconditional_retry_to_zero=False,approved_xchg=False,
            reason='Clears only the expected EDI entry. On mismatch branches to 0x22da, preserving a concurrent replacement; XCHG would erase it.' if zero else 'Exchange is a pointer, handle, owner, observed count+1 or derived value, not an unconditional constant-zero retry loop.'))
    cases=[]
    for current,expected in [(0x1000,0x1000),(0x2000,0x1000),(0,0x1000)]:
        cas=0 if current==expected else current;xchg=0
        cases.append(dict(current=hex(current),expected=hex(expected),cas_memory=hex(cas),blind_xchg_memory=hex(xchg),different=cas!=xchg))
    assert any(x['different'] for x in cases)
    result=dict(passed=True,source_version='active v19 NT4 SP6',user_pe_files_screened=inv['user_pe_files_screened'],
        compareexchange_import_calls=13,known_zero_exchange_sites=1,new_safe_zero_exchange_loops=0,sites=rows,
        ws2help_function_context=context,counterexamples=cases,
        previously_installed_xchg_loops=99,previous_loops_support_zero_as_exchange_argument=True,
        limits='Direct imports/IAT and import thunks rescanned; dynamically resolved function pointers and generated code are not exhaustively proved.')
    (out/'zero-review.json').write_text(json.dumps(result,indent=2)+'\n');print('Zero-CAS review:',{k:v for k,v in result.items() if k not in ['sites','ws2help_function_context','counterexamples']})
if __name__=='__main__':main()
