"""Actual-release measurements; gross per-call time includes equal loop overhead."""
from measure_cas_v20 import *
from verify_runtime_v17 import PresentCapture
from prepare_static_vm_v14 import digest
import statistics,csv,zipfile

def check(version):
    label='cas-measure'+version+'-run1';folder=ROOT/('kernel-386-v'+version);c=PresentCapture(label,folder);r=c.summary
    assert r['invisible'] and r['private_desktop_never_activated'] and r['bugcheck']==['0x0']*5
    assert c.read(0xffdff138,1)==b'\x03'
    assert {'csrss.exe','winlogon.exe','services.exe','lsass.exe'}<={p['name'] for p in r['processes']}
    v=r['cas_measurement'];assert v['marker']=='0x20bed00d' and v['error_mask']==0 and v['error']=='0x0' and v['lock_status']=='0x0'
    assert v['blocks_completed']==REPS*2 and v['iterations']==N and v['repetitions']==REPS
    assert v['frequency_hz']==1193182
    checkpoints=sorted((ROOT/'reports'/label).glob('checkpoint-*.json'),key=lambda p:int(p.stem.split('-')[-1]))
    first=json.loads(checkpoints[0].read_text());assert first['cas_measurement']['marker']=='0x20bed00d','Capture began before benchmark completion; repeat with a later first capture'
    ep=int(next(p['eprocess'] for p in r['processes'] if p['name']=='winlogon.exe'),16);cr3=c.val(ep+0x18)
    m=json.loads((BENCH/'benchmark.json').read_text());wp=pefile.PE(str(BENCH/'winlogon.exe'));code=assemble(m['asm'],m['entry_rva'])
    assert c.read(0x1000000+m['entry_rva'],len(code),cr3)==code
    kp=pefile.PE(str(folder/'user/kernel32.dll'))
    assert c.read(0x77f00000+0x514c,19,cr3)==kp.get_data(0x514c,19)
    old=json.loads((BASE/'ntoskrnl.exe.manifest.json').read_text());hook=old['config']['hook']
    assert c.read(c.base+hook,6)==pefile.PE(str(BASE/'ntoskrnl.exe')).get_data(hook,6),'Diagnostic #UD counters would bias timing'
    if version=='20':
        cm=json.loads((OUT/'cas.json').read_text());k=cm['kernel'];u=cm['user']
        for at,n in [(k['handler_rva'],k['handler_size']),(k['gate_rva'],k['gate_size'])]:assert c.read(c.base+at,n)==c.pe.get_data(at,n)
        assert c.read(0x77f00000+u['entry_rva'],u['entry_size'],cr3)==kp.get_data(u['entry_rva'],u['entry_size'])
        assert c.read(c.base+k['stats_rva']+16,1)==b'\x01'
    cfg=(ROOT/('vm/cas-measure'+version+'-386/86box.cfg')).read_text()
    for value in ['cpu_family = am386dx','cpu_speed = 40000000','cpu_use_dynarec = 0','fpu_type = 387','mem_size = 32768','machine = asus386','time_sync = disabled']:assert value in cfg
    blocks=[]
    for i,row in enumerate(v['records']):
        index,case,n,lo,hi,eax,mem,expected=row;want=(i^(i>>1))&1
        assert index==i and case==want and n==N and eax==0 and mem==(0 if case else 1) and expected==case*2
        ticks=lo+(hi<<32);assert ticks>0
        blocks.append(dict(version='v'+version,index=i,case='success' if case==0 else 'mismatch',calls=n,ticks=ticks,
            seconds=ticks/v['frequency_hz'],microseconds_per_call=ticks/v['frequency_hz']*1e6/n))
    cases={}
    for case in ['success','mismatch']:
        values=[b['microseconds_per_call'] for b in blocks if b['case']==case];assert len(values)==REPS
        cases[case]=dict(blocks=REPS,calls=REPS*N,median_us=statistics.median(values),minimum_us=min(values),maximum_us=max(values),mean_us=statistics.mean(values))
    return dict(version='v'+version,label=label,frequency_hz=v['frequency_hz'],cases=cases,blocks=blocks,
                kernel_sha256=sha((folder/'ntoskrnl.exe').read_bytes()),kernel32_sha256=sha((folder/'user/kernel32.dll').read_bytes()),
                benchmark_sha256=m['output_sha256'],loaded_measured_code_exact=True,first_ram_capture_after_blocks=True,bugcheck=r['bugcheck'])

def main():
    a=check('19');b=check('20');comparison={}
    for case in a['cases']:
        old=a['cases'][case]['median_us'];new=b['cases'][case]['median_us']
        comparison[case]=dict(v19_us=old,v20_us=new,speedup_ratio=old/new,time_reduction_percent=(1-new/old)*100,throughput_increase_percent=(old/new-1)*100)
    installed=json.loads((ROOT/'reports/kernel-386-v20-installed.json').read_text());active=ROOT/'vm/original-386'
    assert digest(active/'disk-386-v20.img')==installed['active_disk_sha256'] and digest(active/'disk-386-v19.img')==installed['rollback_sha256']
    assert 'hdd_02_fn = disk-386-v20.img' in (active/'86box.cfg').read_text(encoding='utf-8-sig')
    result=dict(passed=True,versions=[a,b],comparison=comparison,active_v20_and_v19_rollback_unchanged=True,
        design='Two sequential invisible boots; identical baseline disk and guest benchmark, actual release kernel/KERNEL32; 4096 warmups per case then 8 blocks x 30000 calls per case, alternating pair order. No timing counters/hooks added to release code.',
        limits=['Am386DX40+387/32MiB emulated by 86Box 5.2, dynarec off; not physical-hardware timings.',
                'Resident aligned DWORD, no contention/paging/errors; gross call time includes the same reset/argument/loop overhead.',
                'Eight blocks per case in one boot per release; block ranges describe within-boot variation, not an independent-boot confidence interval.',
                'No system-wide Windows speedup is inferred.'])
    (BENCH/'results.json').write_text(json.dumps(result,indent=2)+'\n')
    with (BENCH/'blocks.csv').open('w',encoding='utf-8-sig',newline='') as f:
        rows=a['blocks']+b['blocks'];w=csv.DictWriter(f,list(rows[0]));w.writeheader();w.writerows(rows)
    es='MEDICION DE INTERLOCKEDCOMPAREEXCHANGE: v20 FRENTE A v19 - 2026-12-02\n\n'
    en='INTERLOCKEDCOMPAREEXCHANGE MEASUREMENTS: v20 VS v19 - 2026-12-02\n\n'
    for case,c in comparison.items():
        es+=f"{case}: v19 {c['v19_us']:.6f} us/llamada; v20 {c['v20_us']:.6f} us/llamada.\nRelacion v19/v20 {c['speedup_ratio']:.6f}x; reduccion de tiempo {c['time_reduction_percent']:.3f}%; cambio de rendimiento {c['throughput_increase_percent']:.3f}%.\n\n"
        en+=f"{case}: v19 {c['v19_us']:.6f} us/call; v20 {c['v20_us']:.6f} us/call.\nOld/new ratio {c['speedup_ratio']:.6f}x; time reduction {c['time_reduction_percent']:.3f}%; throughput change {c['throughput_increase_percent']:.3f}%.\n\n"
    es+='Metodo: Am386 DX40 + 387, 32 MiB, 86Box 5.2, dynarec desactivado. Dos arranques consecutivos invisibles, mismo disco base y ejecutable de prueba; solo cambia el kernel/KERNEL32 de cada publicacion. 4096 llamadas de calentamiento por caso, ocho bloques de 30000 llamadas por caso: 480000 medidas por version. Orden alternado exito/fallo y fallo/exito. NtQueryPerformanceCounter a 1193182 Hz. Lectura de RAM retrasada hasta que los bloques terminaron; datos fijados en memoria. Binarios de publicacion exactos sin contadores de diagnostico.\n\nTiempo por llamada incluye el mismo bucle (reiniciar dato, argumentos y salto). Memoria alineada y residente, sin contencion ni fallos de pagina/acceso. Son tiempos de emulacion, no hardware fisico ni aceleracion global de Windows. Ocho bloques en un arranque por version; no se presenta como ocho arranques independientes. Valores completos y rangos: results.json y blocks.csv. El disco v20 activo y el respaldo v19 quedaron intactos.\n'
    en+=result['design']+'\n\n'+'\n'.join(result['limits'])+'\n\nActive v20 and rollback v19 remain unchanged. Full samples/ranges: results.json and blocks.csv.\n'
    (BENCH/'RESULTADOS-ES.txt').write_text(es,encoding='utf-8');(BENCH/'RESULTS-EN.txt').write_text(en,encoding='utf-8')
    doc=ROOT/'documentation/v20';shutil.copyfile(BENCH/'RESULTADOS-ES.txt',doc/'CAS-benchmark-ES.txt');shutil.copyfile(BENCH/'RESULTS-EN.txt',doc/'CAS-benchmark-EN.txt')
    files=[(BENCH/name,name) for name in ['RESULTADOS-ES.txt','RESULTS-EN.txt','results.json','blocks.csv','benchmark.json','control-flow-tests.json']]
    for name in ['measure_cas_v20.py','boot_cas_measure.py','test_cas_measure.py','analyze_cas_measure.py','boot_86box_private_v14.py','prepare_cas_lab.py']:files.append((ROOT/name,'scripts/'+name))
    for version in ['19','20']:
        label='cas-measure'+version+'-run1'
        for name in ['result.json','guest-ram.bin']:files.append((ROOT/'reports'/label/name,'reports/'+label+'/'+name))
        files.append((BENCH/('v'+version)/('cas-measure'+version+'-386-prepared.json'),'reports/v'+version+'-prepared.json'))
    manifest={name:sha(path.read_bytes()) for path,name in files};target=ROOT/'NT4-386-v20-vs-v19-CAS-benchmark.zip'
    with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as z:
        for path,name in files:z.write(path,name)
        z.writestr('SHA256.json',json.dumps(manifest,indent=2)+'\n')
    with zipfile.ZipFile(target) as z:
        assert z.testzip() is None
        for name,h in manifest.items():assert sha(z.read(name))==h
    print(json.dumps(comparison,indent=2));print('Measurement archive verified:',target.stat().st_size,sha(target.read_bytes()))
if __name__=='__main__':main()
