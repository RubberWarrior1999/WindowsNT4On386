"""Verify research safety, exact binaries and matched invisible timings."""
from cas_fast_v20 import *
from verify_runtime_v17 import PresentCapture
from prepare_static_vm_v14 import digest
import statistics,csv,zipfile
DOC=ROOT/'documentation/CAS-fast-study'
def safety():
    m=json.loads((STUDY/'cas.json').read_text());units=json.loads((STUDY/'unit-tests.json').read_text());assert units['passed']
    p=pefile.PE(str(STUDY/'ntoskrnl.exe'));q=pefile.PE(str(RELEASE/'ntoskrnl.exe'))
    assert p.verify_checksum();assert p.OPTIONAL_HEADER.ImageBase==q.OPTIONAL_HEADER.ImageBase
    def imports(x):return [(d.dll,s.name,s.ordinal,s.address) for d in x.DIRECTORY_ENTRY_IMPORT for s in d.imports]
    def exports(x):return {(s.name,s.ordinal):s.address for s in x.DIRECTORY_ENTRY_EXPORT.symbols}
    def relocs(x):return {e.rva for b in x.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3}
    assert imports(p)==imports(q) and exports(p)==exports(q) and relocs(p)==relocs(q)
    expected=json.loads((ROOT/'reports/v20-reference486-final-seh/result.json').read_text())['cas_tests'];rows=[]
    for label,family in [('cas-fast-seh386-run1',3),('cas-fast-seh486-run1',4)]:
        c=PresentCapture(label,STUDY);r=c.summary;v=r['cas_tests'];assert r['invisible'] and r['bugcheck']==['0x0']*5
        assert v['marker']=='0x20ca600d' and v['setup_error']=='0x0' and v['fault_cases']==10 and v['unexpected_return_mask']==0
        assert v['cow_values']==expected['cow_values'] and v['exceptions']==expected['exceptions']
        t=v['thread_replacement'];assert t[0]=='0x22222222' and t[1]=='0x11111111' and t[6:]==['0x22222222','0x22222222','0x0','0x0']
        assert c.read(0xffdff138,1)[0]==family
        assert c.read(c.base+0x588bc,6)==p.get_data(0x588bc,6)
        assert c.read(c.base+m['fast_rva'],m['fast_size'])==p.get_data(m['fast_rva'],m['fast_size'])
        assert c.read(c.base+m['kernel']['stats_rva']+16,1)[0]==(1 if family==3 else 0)
        rows.append(dict(label=label,cpu_family=family,matched_native_error_contexts=10,real_cow_passed=True,real_thread_replacement_preserved=True,fast_code_exact=True,bugcheck=r['bugcheck']))
    report=dict(passed=True,prototype_only=True,units=units,pe_integrity=True,guest_tests=rows,native_486_kernel32_identical=True,
                full_v20_memory_error_path_unchanged=True,rf_context_path_unchanged=True)
    (STUDY/'safety.json').write_text(json.dumps(report,indent=2)+'\n');return report

def timing(kind):
    label='cas-fast-'+kind+'-run1';folder=RELEASE if kind=='base386' else STUDY;c=PresentCapture(label,folder);r=c.summary;m=json.loads((STUDY/'cas.json').read_text())
    assert r['invisible'] and r['bugcheck']==['0x0']*5 and c.read(0xffdff138,1)==b'\x03'
    v=r['cas_measurement'];assert v['marker']=='0x20bed00d' and v['error']=='0x0' and v['lock_status']=='0x0' and v['error_mask']==0 and v['blocks_completed']==16
    assert v['frequency_hz']==1193182 and v['iterations']==30000 and v['repetitions']==8
    checkpoints=sorted((ROOT/'reports'/label).glob('checkpoint-*.json'),key=lambda p:int(p.stem.split('-')[-1]))
    assert json.loads(checkpoints[0].read_text())['cas_measurement']['marker']=='0x20bed00d'
    if kind=='perf386':
        assert r['fast_gate_exact'];assert c.read(c.base+m['fast_rva'],m['fast_size'])==c.pe.get_data(m['fast_rva'],m['fast_size'])
    else:
        k=m['kernel'];assert c.read(c.base+0x588bc,6)==c.pe.get_data(0x588bc,6)
        for at,n in [(k['gate_rva'],k['gate_size']),(k['handler_rva'],k['handler_size'])]:assert c.read(c.base+at,n)==c.pe.get_data(at,n)
    k=m['kernel'];assert c.read(c.base+k['original_ud_hook_rva'],6)==pefile.PE(str(RELEASE/'ntoskrnl.exe')).get_data(k['original_ud_hook_rva'],6)
    kp=pefile.PE(str(RELEASE/'user/kernel32.dll'));ep=int(next(x['eprocess'] for x in r['processes'] if x['name']=='winlogon.exe'),16);cr3=c.val(ep+0x18)
    assert c.read(0x77f00000+0x514c,19,cr3)==kp.get_data(0x514c,19)
    u=m['user'];assert c.read(0x77f00000+u['entry_rva'],u['entry_size'],cr3)==kp.get_data(u['entry_rva'],u['entry_size'])
    bench=ROOT/'cas-measure-v19-v20';bm=json.loads((bench/'benchmark.json').read_text());wp=pefile.PE(str(bench/'winlogon.exe'))
    code=assemble(bm['asm'],bm['entry_rva']);assert c.read(0x1000000+bm['entry_rva'],len(code),cr3)==code
    cfg=(ROOT/('vm/cas-fast-'+kind+'/86box.cfg')).read_text()
    for value in ['cpu_family = am386dx','cpu_speed = 40000000','cpu_use_dynarec = 0','fpu_type = 387','mem_size = 32768','time_sync = disabled']:assert value in cfg
    blocks=[]
    for i,row in enumerate(v['records']):
        n,case,calls,lo,hi,eax,mem,expected=row;assert n==i and case==((i^(i>>1))&1) and calls==30000 and eax==0 and mem==(0 if case else 1) and expected==case*2
        ticks=lo+(hi<<32);assert ticks>0
        blocks.append(dict(variant=kind,index=i,case='mismatch' if case else 'success',calls=calls,ticks=ticks,microseconds_per_call=ticks/v['frequency_hz']*1e6/calls))
    cases={}
    for case in ['success','mismatch']:
        values=[b['microseconds_per_call'] for b in blocks if b['case']==case];assert len(values)==8
        cases[case]=dict(median_us=statistics.median(values),min_us=min(values),max_us=max(values),mean_us=statistics.mean(values))
    return dict(label=label,kernel_sha256=sha((folder/'ntoskrnl.exe').read_bytes()),benchmark_sha256=bm['output_sha256'],cases=cases,blocks=blocks,loaded_code_exact=True)

def main():
    checks=safety();a=timing('base386');b=timing('perf386');comparison={}
    for case in a['cases']:
        old=a['cases'][case]['median_us'];new=b['cases'][case]['median_us'];comparison[case]=dict(v20_us=old,prototype_us=new,speedup=old/new,time_reduction_percent=(1-new/old)*100,throughput_increase_percent=(old/new-1)*100)
    installed=json.loads((ROOT/'reports/kernel-386-v20-installed.json').read_text());active=ROOT/'vm/original-386'
    assert digest(active/'disk-386-v20.img')==installed['active_disk_sha256'] and digest(active/'disk-386-v19.img')==installed['rollback_sha256']
    assert 'hdd_02_fn = disk-386-v20.img' in (active/'86box.cfg').read_text(encoding='utf-8-sig')
    report=dict(passed=True,prototype_only=True,installed=False,safety=checks,baseline=a,prototype=b,comparison=comparison,
        active_v20_unchanged=True,rollback_v19_unchanged=True,
        limits=['Emulated Am386DX40/387/32MiB, not physical hardware.','Resident aligned DWORD without contention; equal reset/argument/loop overhead included.','Eight blocks of 30000 calls per case in one separate boot per variant; no independent-boot confidence interval.','Cross-page, missing, read-only and COW cases retain full v20 handling; their timing is not claimed to improve.','One CPU, ordinary RAM under 32MiB, no NMI/DMA writers.'])
    (STUDY/'results.json').write_text(json.dumps(report,indent=2)+'\n');DOC.mkdir(exist_ok=True)
    for name in ['cas.json','unit-tests.json','safety.json','results.json']:shutil.copyfile(STUDY/name,DOC/name)
    with (DOC/'samples.csv').open('w',encoding='utf-8-sig',newline='') as f:
        rows=a['blocks']+b['blocks'];w=csv.DictWriter(f,list(rows[0]));w.writeheader();w.writerows(rows)
    m=json.loads((STUDY/'cas.json').read_text())
    common=f'''\nMETRICS (median of 8 blocks x 30000 calls per case; same loop included)\n'''
    for case,c in comparison.items():common+=f"{case}: v20={c['v20_us']:.6f} us, fast={c['prototype_us']:.6f} us, ratio={c['speedup']:.6f}x, time reduction={c['time_reduction_percent']:.3f}%, throughput increase={c['throughput_increase_percent']:.3f}%.\n"
    common+=f'''\nPrivate QSI entry detour: kernel RVA 0x588bc -> {hex(m['fast_rva'])} ({m['fast_size']} bytes).
Original full v20 gate retained at RVA {hex(m['kernel']['gate_rva'])}.
Kernel source SHA256: {m['source_kernel_sha256']}
Kernel prototype SHA256: {m['output_kernel_sha256']}
Unchanged KERNEL32 SHA256: {m['kernel32_sha256']}
Benchmark binary SHA256: {a['benchmark_sha256']}
Active v20 disk SHA256: {installed['active_disk_sha256']}
Rollback v19 disk SHA256: {installed['rollback_sha256']}
'''
    es='''ESTUDIO: CAMINO CAS RAPIDO ADICIONAL PARA 386 - 2026-12-02
PROTOTIPO DE INVESTIGACION. v20 SIGUE ACTIVA; NO SE INSTALO ESTA VARIANTE.

Se combina el selector de CPU y el commit de la operacion habitual en una
ruta que guarda cuatro registros y flags, sin PUSHAD ni un segundo prologo
del auxiliar. Las consultas QSI ordinarias reproducen el MOV EAX,FS:[0]
original tras restaurar flags. Se mantiene el mismo detector/cache de CPU,
KeNumberProcessors=1, PreviousMode, TrapFrame real, CS/VM e IRQL.

Solo se admite un DWORD completo en una pagina de usuario residente RW.
Se validan limites/desbordamiento y MmUserProbeAddress; PDE presente/RW/user
y sin pagina grande se comprueba con AND 0x87/CMP 7; PTE presente/RW/user con
AND 7/CMP 7. El PFN debe ser RAM ordinaria bajo 32 MiB, fuera del hueco VGA.
Las comprobaciones y el commit ocurren bajo CLI; no se cachean direcciones,
PTE ni permisos entre llamadas. No se eliminan protecciones ni se modifican PTE.
CAS conserva la comparacion del DWORD completo y el valor anterior; incluso
si no coincide se escribe el valor anterior, como exige la preparacion RW.

Al rechazar el caso rapido se restauran pila, registros y flags exactamente
antes de saltar a la entrada completa anterior. COW, paginas ausentes/RO,
cruces, guard y errores usan el v20 original sin cambiar. KERNEL32 y su ruta
486 son byte a byte identicos; los helpers completos, reparacion RF, exports,
imports, relocaciones anteriores y hook #UD tambien se conservan.

La bateria de codigo maquina verifica dos bases, 13 perfiles CPU, cache
fria/caliente, IF0/IF1, direcciones alineadas/no alineadas, bordes de pagina,
limites de RAM, permisos, COW y rechazo sin tocar datos. Los recuentos exactos
estan en unit-tests.json. NT4 real en 86Box/386 y QEMU/486 pasa los diez
contextos de error de referencia, COW exitoso/fallido/entre paginas, guard,
reparacion y continuacion del handler y reemplazo de otro hilo sin borrarlo.
Ambos arrancan sin BSOD; toda ejecucion fue invisible.

Rendimiento: v20 y el prototipo se arrancaron por separado con el mismo
ejecutable de prueba, 4096 calentamientos por caso y ocho bloques de 30000
llamadas por caso, orden de pares alternado. Sin contadores de diagnostico;
la captura de RAM comienza despues de terminar los bloques. Se verifican
los bytes cargados y resultados. Son tiempos de emulacion con bucle comun,
memoria alineada residente y sin contencion; no aceleracion global de Windows
ni medicion de hardware fisico. Los casos que vuelven a v20 pagan la seleccion
adicional; no se afirma que sus errores o page faults sean mas rapidos.
Dominio: un 386, 32 MiB de RAM ordinaria, sin escritores NMI/DMA ni SMP.

Reproduccion: cas_fast_v20.py, test_cas_fast_v20.py, prepare_cas_fast.py,
boot_cas_fast.py y analyze_cas_fast.py, con el proyecto y las publicaciones
exactas existentes. El paquete no es un instalador. Los discos temporales
se eliminan al terminar; se conservan payload de laboratorio, capturas e
informes. El disco y configuracion activos de v20 y el respaldo v19 no cambian.
'''
    en='''RESEARCH: ADDITIONAL FAST 386 CAS PATH - 2026-12-02
RESEARCH PROTOTYPE. ACTIVE v20 IS UNCHANGED; THIS VARIANT IS NOT INSTALLED.

The CPU gate and ordinary CAS commit are fused, saving four registers/flags
instead of PUSHAD plus a second helper prologue. Ordinary QSI calls restore
flags and replay original MOV EAX,FS:[0]. Existing CPU cache/detector,
single-CPU, PreviousMode, genuine trap frame, CS/VM and IRQL checks remain.
The fast domain is one complete DWORD in a resident user-RW page. Bounds,
overflow, probe limit, PDE flags including no large page, PTE flags and RAM
PFN bounds/VGA exclusion are checked under CLI. Permission tests are grouped
with masks; no PTE/permission/address is cached across calls or changed by hand.
Full conditional CAS and old-word return remain; mismatch still writes back
the old word. Any rejection restores original registers, stack and flags
before the unchanged full v20 gate. COW, absent/RO/cross-page/guard/error paths
remain original. KERNEL32/native 486, complete helpers, RF repair, exports,
imports, original relocations and #UD hook are unchanged.

Actual machine code tests cover two bases, 13 CPU profiles, cold/warm cache,
IF0/IF1, aligned/unaligned/page/RAM boundaries and pristine rejected handoffs.
Real NT4 guests on invisible 386/86Box and 486/QEMU match ten native fault
contexts and pass real COW success/failure/crossing, guard, repair/continue,
and second-thread replacement retention, without BSOD. Counts: unit-tests.json.

Performance uses sequential separate boots, identical benchmark binary,
4096 warmups/case then eight 30000-call blocks/case in alternating pair order.
No release-code timing counters; RAM capture occurs after completion. Loaded
bytes and block returns/memory are checked. Gross times include identical
loop overhead; resident aligned memory without contention. Emulator timings
do not establish physical hardware or system-wide Windows gains. Rejected
paths pay additional selection overhead, without a claimed paging/error
speedup. Scope: one 386, ordinary RAM below 32 MiB, no NMI/DMA writers/SMP.
Scripts require the existing project and exact releases. The lab payload is
not an installer; temporary disks are removed, evidence retained. Active
v20 and rollback v19 disk/config are unchanged.
'''
    (DOC/'ESTUDIO-ES.txt').write_text(es+common,encoding='utf-8');(DOC/'STUDY-EN.txt').write_text(en+common,encoding='utf-8')
    files=[(p,'documentation/'+p.name) for p in DOC.iterdir() if p.is_file()]
    files += [(STUDY/'ntoskrnl.exe','prototype/ntoskrnl.exe'),(STUDY/'user/kernel32.dll','prototype/kernel32.dll')]
    scripts=['cas_fast_v20.py','test_cas_fast_v20.py','prepare_cas_fast.py','boot_cas_fast.py','analyze_cas_fast.py',
             'prepare_cas_lab.py','boot_86box_private_v14.py','cas_guest_v20.py','boot_cas_v20.py','measure_cas_v20.py','boot_cas_measure.py']
    files += [(ROOT/name,'scripts/'+name) for name in scripts]
    for kind in ['seh386','seh486','base386','perf386']:
        files.append((STUDY/('prepared-'+kind)/('cas-fast-'+kind+'-prepared.json'),'reports/prepared-'+kind+'.json'))
    files.append((ROOT/'cas-measure-v19-v20/benchmark.json','reports/benchmark.json'))
    for label in ['cas-fast-seh386-run1','cas-fast-seh486-run1','cas-fast-base386-run1','cas-fast-perf386-run1']:
        for name in ['result.json','guest-ram.bin']:files.append((ROOT/'reports'/label/name,'reports/'+label+'/'+name))
    manifest={name:sha(path.read_bytes()) for path,name in files};target=ROOT/'NT4-386-fast-CAS-research.zip'
    with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as z:
        for path,name in files:z.write(path,name)
        z.writestr('SHA256.json',json.dumps(manifest,indent=2)+'\n')
    with zipfile.ZipFile(target) as z:
        assert z.testzip() is None
        for name,h in manifest.items():assert sha(z.read(name))==h
    print(json.dumps(comparison,indent=2));print('Verified research archive',target.stat().st_size,sha(target.read_bytes()))
if __name__=='__main__':main()
