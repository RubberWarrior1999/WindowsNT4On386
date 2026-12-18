"""Closure only: verify evidence, preserve the late-deadline detection honestly."""
from v58_common import *
from inspect_installed_boot import FAT16
from vm_preflight_v58 import inventory
import zipfile,psutil

ACTIVE=['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT']

def main():
    assert deadline_reached()and not LOCK.exists()and not(OUT/'active-vm.lock').exists()
    statuses=[]
    for p in OUT.glob('*resource-wait*.json'):
        r=read(p);assert r['state']not in ACTIVE,(p,r['state']);statuses.append(dict(path=p.name,**r))
    latest=OUT/'atomic-kernel-TF386-r1-compact-checkpoint.json';record=read(latest);archive=ROOT/record['archive'];assert sha(archive)==record['archive_sha256']
    from delta_reader_v57 import DeltaDisk
    disks=[]
    token='V58-CLOSURE-READONLY-'+str(os.getpid());fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(fd,token.encode());os.close(fd)
    try:
        with zipfile.ZipFile(archive)as z:
            assert z.testzip()is None
            for row in record['manifest']['disks']:
                d=DeltaDisk(latest,row['name'])
                try:assert sha(WORK/row['name'])==row['sha256'];disks.append(dict(name=row['name'],sha256=row['sha256'],bytes=d.length,full_stream_reconstruction_equals_WORK=True))
                finally:d.close()
        parent=read(OUT/'parent-resumption.json');modules=[];fs=FAT16(WORK/'disk-cas-lab.img')
        try:
            for row in parent['modules']:
                assert hashlib.sha256(fs.content(row['guest_path'])).hexdigest()==row['sha256'];modules.append(row)
        finally:fs.close()
    finally:assert LOCK.read_text()==token;LOCK.unlink()
    refs=parent['protected_references_and_sources']
    for row in refs:
        p=Path(row['path']);p=p if p.is_absolute()else ROOT/p;assert sha(p)==row['sha256'],p
    receipt=PARENT/'FINAL-RECEIPT-20261211.json';assert sha(receipt)==parent['parent_receipt_sha256'];old=read(receipt)
    for row in old['artifacts']:
        p=OUT/('parent-'+row['path'])if row['path']in['AGENTS.md','CURRENT-STATE.md','INTERRUPTIONS.md']else ROOT/row['path'];assert sha(p)==row['sha256'],p
    for n in ['AGENTS.md','CURRENT-STATE.md','INTERRUPTIONS.md']:assert(ROOT/n).read_bytes().startswith((OUT/('parent-'+n)).read_bytes())
    integrity=dict(time_UTC=utcnow(),passed=True,parent2454_artifacts_verified=len(old['artifacts']),parent_receipt_sha256=sha(receipt),
        latest_working_disk_checkpoint=str(latest.relative_to(ROOT)),latest_working_disk_checkpoint_sha256=sha(latest),archive_sha256=sha(archive),ZIP_CRC_verified=True,
        disks=disks,modules=modules,protected_references_and_sources=refs,parent_root_document_prefixes_exact=True,coordinators=statuses,remaining_emulators_foreign_and_untouched=inventory()[0],budget=budget())
    emit('closure-integrity-final.json',integrity)
    facts={}
    paths={
      'EA_PIT':'atomic-EA-PIT/measurement/r1-analysis.json','EA_FLAGS83_PIT':'atomic-EA-FLAG-PIT/measurement/r1-analysis.json','Compare64_PIT':'Compare64-PIT/measurement/r1-analysis.json',
      'CPL0_normal6':'kernel-prefix-mode0386-r2-analysis.json','CPL0_BP6':'kernel-prefix-BP-async386-r1-analysis.json','CPL0_TF6':'kernel-prefix-TF-async386-r1-analysis.json',
      'full_helper12_reused':'full-helper-kernel386-r1/completed12-normal-case-audit.json','full_helper48':'full-helper-kernel386-r2-analysis.json',
      'XADD60_original_negative':'atomic-kernel386-r1-analysis.json','XADD60_lifetime_review':'atomic-kernel386-r1/post-return-context-lifetime-review.json','XADD_TF6':'atomic-kernel-TF386-r1-analysis.json',
      'MDL_owner':'MDL-owner386-r1-analysis.json','MDL128_censor':'MDL-owner/unjoined128-free-entry-censor-analysis.json',
      'NMI_callbacks':'NMI-display-consumers/actual-HAL-VideoPort-S3-reset-binding.json','gap4_unmeasured':'atomic-FLAG-gap4/layout-and-semantic-transfer.json'}
    for name,p in paths.items():
        path=OUT/p;r=read(path);f=dict(path=p,sha256=sha(path),time_UTC=r.get('time_UTC'))
        for key in ['passed','total_events','functional_workload_pass','target_events','allocation_generations','free_invocations_completed','classifications']: 
            if key in r:f[key]=r[key]
        if 'cells'in r:f.update(samples=len(r['all_rows']),cells=[{k:c[k]for k in ['n','median_saving_cycles','bootstrap95','AA_BB_p95','whole_service_fixture_saving_gate_passed']}for c in r['cells']])
        facts[name]=f
    session=read(OUT/'session.json');deadline=datetime.fromisoformat(session['deadline_UTC']);late=[]
    for p in list(ROOT.glob('*v58*'))+list(OUT.rglob('*')):
        if p.is_file()and p.suffix.lower()in['.py','.c','.json','.md','.asm','.h']and datetime.fromtimestamp(p.stat().st_mtime,timezone.utc)>deadline:
            late.append(dict(path=str(p.relative_to(ROOT)),mtime_UTC=datetime.fromtimestamp(p.stat().st_mtime,timezone.utc).isoformat()))
    session.update(status='COMPLETE_TIMEBOX',ended_UTC=utcnow(),all_research_contracts_complete=False,new_admitted=0,new_integrated=0,new_ISOs=0,
        deadline_detection_delayed_during_offline_analysis=True,last_attempted_native_start_rejected_by_existing_time_guard=True,
        late_offline_preparation_not_a_native_experiment_or_validated_benefit=True,no_future_work_scheduled=True)
    mutable('session.json',session)
    emit('report-evidence-current.json',dict(time_UTC=utcnow(),session=session,facts=facts,late_offline_or_closure_files=late,
        all_own_coordinators_closed=True,actual_PE_reusable_or_reused_bytes=0,integrated_OS_speedup_not_measured=True,original_negative_and_unknown_results_preserved=True,Strict_Performance_R53_ISOv25_unchanged=True))
    candidates=[]
    for name,closed,opens in [
      ('PrepareWrite zero23','Full529B native NT4 component60cases; own CPL0 normal/BP/TF; original prologue and suffix retained; prior51cycle PIT preserved','Bound actual necessary consumers and ownership/lifetime to explicit deploymentD, then applicable private-image/API/stability/reboot gates.'),
      ('PrepareWrite ENTER20','Full529B native NT4 component60cases; own CPL0 normal/BP/TF; early-load/caller composition; prior63cycle PIT preserved','Same bounded deployment obligations; SS/RF off-domain engine negatives retained, no universal ENTER fault certificate.'),
      ('Active XADD EA/FLAGS','EA~2cycles, combined83~3cycles; actual NT4 functional60subset and whole-body TF6/952events with live128B context','Full PE consumer/reference/ownership closure and CPU-dispatch layout; private OS regressions not performed. First60 late-context negative retained.'),
      ('FLAGS gap4 layout','Decoded semantic transfer; bothCALLs/native/shared suffix PCs retained; isolated4B potential island','Prepared after deadline; qualification/PIT NOT STARTED. External reference closure and real PE reuse not certified.'),
      ('AddLarge POP43/49 and PFN340/346','Sealed prior positive component proofs and timing retained without replay','Existing native recovery/provider/lifetime obligations remain; PFN monolithicUNKNOWN unchanged.'),
      ('CompareExchange64 regalloc47','12native qualification controls and384samples; median0cycles','No speed benefit measured.3bodybytes only potential; SS/DS domain and eventual layout/recovery remain.')]:
        candidates.append(dict(candidate=name,closed_scope=closed,open=opens,admitted=False,integrated=False,identical_Microsoft_debug_steps_not_required=True))
    emit('admission-ledger-final.json',dict(time_UTC=utcnow(),candidates=candidates,eligible_binary_optimization_set=[],new_admitted=0,new_integrated=0,new_ISOs=0,actual_PE_bytes_reclaimed=0,
        debugging_checks_only_for_correct_functional_continuation=True,original_contracts_unchanged=True))
    marker='v58 cierre verificado y deteccion tardia del plazo 2026-12-11'
    body='Ventana autorizada02:28:49-10:28:49UTC11dic(22:28:49-06:28:49Caracas). Detecciontardia11:26UTCduranteanalisis/preparacionoffline; ultimo intento gap4rechazadopor guardhorario, ningun experimento nativo nuevo iniciadofuera deventana. No reinterpretar esto como extension autorizada. Todos coordinadorespropioscerrados/locks ausentes. Helpercompleto60 pasa(12reusados+48nuevos) conMM/raise/unwind originales; XADD60 todosoutputsfuncionales pasan,negativodecontextopostretorno1conservadoyclasificadocomomuestreofueradelavida; nuevoTF6/952eventos pasa128Bcontextovivo,160/158/158pasos porgrupo. EA~2ciclos ycombinado83~3ciclos medidos; Compare64mediana0. MDL128sinfreejoined tienen128candidatosfreebrutosnoidentificados(27reason5,101reason12), no cerrarvida niprobarfugas. Gap4layoutpreparado/nomedido/PEreutilizado0. UltimaWORK atomic-kernel-TF386-r1compact941891B,CRC/reconstruccion/discos3/modulos4/protegidos6/padre2454verificados. Nadaadmitido/integrado/ISO nuevo. No reanudar runners ni trabajo futuro sin nueva autorizacion.'
    for n in ['CURRENT-STATE.md','INTERRUPTIONS.md']:append_bytes(ROOT/n,marker,body)
    append_bytes(ROOT/'AGENTS.md',marker,'La sesion v58 termino; usar recibo final e informe. No reiniciar coordinadores ni ampliarplazo. Politica funcionaldelusuario:FLAGS,atomicidad,funcionalidad yrecuperacion,sin identidadexacta de pasos deMicrosoft. '+body)
    append_bytes(OUT/'NEXT-ACTIONS.md',marker,'Proxima autorizacion:leer recibo/checkpointfinalyvalidarWORKsinrestaurar. Reutilizar60helper/60subsetXADD/TF952/PIT positivos. Primero cerrarD/consumidoresnecesarios yreferencias reales;gap4solo preparado,nocontarcomoPEmedido. MantenernegativosSS/RF,UNKNOWNPFN,Compare0ycensuraMDL. Ninguncoordinadoractivo niprogramacionfutura.')
    q=read(OUT/'research-queue.json');q.update(updated_UTC=utcnow(),active_coordinator=None,prepared_next_coordinator=None,session_closed=True)
    for t in q['tasks']:
        if t['id']=='V5809':t['state']='CLOSURE_INTEGRITY_REPORT_CHECKPOINT_RECEIPT'
        elif t['id']in['V5802','V5803']:t['state']='FULL_HELPER60_PASS_CPL0_PREFIX_BP_TF_PASS;BOUNDED_SYSTEM_ADMISSION_PENDING'
        elif t['id']=='V5806':t['state']='OWNER645_GENERATIONS517_FREES;128UNJOINED_HAVE_UNQUALIFIED_RAW_FREE_CANDIDATES;NO_LIFETIME_RELAXATION'
        elif t['id']=='V5807':t['state']='EA2_AND_COMBINED3CYC;XADD60_FUNCTIONAL_SUBSET_AND_TF6_952_PASS;COMPARE64_MEDIAN0'
        elif t['id']=='V5810':t['state']='2532POTENTIAL_BODY_BYTES;GAP4_LAYOUT_UNMEASURED;NO_REAL_PE_REUSE'
    mutable('research-queue.json',q)
    print('Closure integrity verified, facts and final ledger sealed; last native start rejected after deadline, no future work')

if __name__=='__main__':main()
