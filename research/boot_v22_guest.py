"""Run final or instrumented GDI checks without ever activating a VM window."""
from cas_folds_v22 import *
from boot_iso_v21 import summary as base_summary
from analyze_static_runtime_v14 import Capture


def summary(data,kind):
    result=base_summary(data)
    if not result.get('kernel_present'):return result
    c=Capture.__new__(Capture);c.data=data;c.base=int(result['kernel_base'],16)
    c.payload_dir=ROOT/'cas-fast-v20';c.pe=pefile.PE(str(c.payload_dir/'ntoskrnl.exe'));c.ex={x.name.decode():c.base+x.address for x in c.pe.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
    try:
        modules={x['name'].lower():x for x in c.modules()}
        if 'win32k.sys' in modules:
            base=int(modules['win32k.sys']['base'],16);variant='mp' if kind in ['normal486','diag386'] else 'up'
            if kind.startswith('diag'):
                m=json.loads((OUT/'guest-lab'/('win32k-'+variant+'.json')).read_text())
                result['win32k_call_counts']=list(struct.unpack('<11I',c.read(base+m['counters_rva'],44)))
                result['win32k_bts_executions']=c.val(base+m['bts_counter_rva'])
            else:
                m=json.loads((OUT/('win32k-'+variant+'.json')).read_text());expected=Path(m['output']).read_bytes()
                if variant=='mp':
                    from make_fast_cas_iso import unlocked
                    expected=unlocked(expected)
                from test_static_386_v14 import rebased
                image=rebased(pefile.PE(data=expected),base)
                result['win32k_new_stub_exact']=c.read(base+m['stub_rva'],m['stub_size'])==image[m['stub_rva']:m['stub_rva']+m['stub_size']]
                result['win32k_11_calls_exact']=all(c.read(base+site,5)==image[site:site+5] for site in CALLS)
        if kind.startswith('diag'):
            gm=json.loads((OUT/'guest-lab/gdi-worker.json').read_text());c.summary=result
            for process in result.get('processes',[]):
                if process['name'].lower()!='winlogon.exe':continue
                ep=int(process['eprocess'],16);cr3=c.val(ep+0x18);peb=c.val(ep+0x18c);imagebase=c.val(peb+8,cr3)
                at=imagebase+gm['state_rva'];header=c.read(at,0x50,cr3)
                result['gdi_worker_header']=[hex(x) for x in struct.unpack('<20I',header)]
                result['gdi_workers']=[dict(zip(['marker','step','cycles','error_return'],struct.unpack('<4I',c.read(at+0x400+n*0x100,16,cr3)))) for n in range(2)]
    except (ValueError,KeyError,struct.error) as error:result['v22_analysis_error']=str(error)
    return result


if __name__=='__main__':
    kind,label,seconds=sys.argv[1:];assert kind in ['normal386','normal486','diag386','diag486']
    vm=ROOT/'vm'/('iso-v22-'+kind)
    if kind.endswith('486'):
        import headless_boot_v14 as boot
        out=ROOT/'reports'/label;assert not out.exists();out.mkdir();boot.VM=vm;boot.summary=lambda data:summary(data,kind)
        boot.qemu(out,int(seconds),'disk-cas-lab.img')
    else:
        import boot_86box_private_v14 as boot
        sys.argv=[sys.argv[0],label,seconds];boot.main(vm_dir=vm,summary_fn=lambda data:summary(data,kind),post_logon_seconds=120 if kind.startswith('diag') else 90)
