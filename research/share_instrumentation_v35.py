"""Publish versioned local limitations and methodology to the requested projects."""
from superopt_v34 import *
from cache_cas_v35 import OUT,Store,lock,atomic_json
import unicorn,platform
SHARED=ROOT.parent/'x86-instrumentation-limitations';ISSUE='IDIV-USE32-INT64MIN-MINUS1-20261203'

def main():
    SHARED.mkdir(exist_ok=True);store=Store(SHARED/'immutable');files=[]
    artifacts=[OUT/'division-engine-probe.json',OUT/'IDIV-DE-formal.json',OUT/'IDIV-DE-regression.json',OUT/'IDIV-DE-verdict-tests.json',OUT/'IDIV-DE-bench/manifest-DE.json',ROOT/'idiv_de_regression_v35.py',ROOT/'test_idiv_regression_v35.py',ROOT/'division_relations_v35.py']
    artifacts += [Path(a['path']) for a in json.loads((OUT/'IDIV-DE-formal.json').read_text())['SMT']]
    artifacts += sorted((OUT/'IDIV-DE-runtime/reports').glob('*/result.json'))
    for p in artifacts:
        if p.exists():files.append(dict(original=str(p),**store.publish(p.read_bytes())))
    binaries=[dict(path=str(p),sha256=core.sha(p.read_bytes())) for p in Path(unicorn.__file__).parent.rglob('*.dll')]
    old=ROOT/'reports/SUPEROPT35-IDIV-DE-am386-dx40/result.json';legacy=json.loads(old.read_text()) if old.exists() else {}
    regression=json.loads((OUT/'IDIV-DE-regression.json').read_text()) if (OUT/'IDIV-DE-regression.json').exists() else None
    entry=dict(id=ISSUE,unicorn=dict(version=unicorn.__version__,python_arch=platform.architecture()[0],binaries=binaries,probe=json.loads((OUT/'division-engine-probe.json').read_text()),verdict='HOST_FAILURE_NOT_ARCHITECTURAL_PASS'),
        architectural_contract=dict(mode='USE32',instruction='F7 F9 / IDIV ECX',EDX='80000000',EAX='00000000',ECX='FFFFFFFF',dividend='INT64_MIN',divisor=-1,mathematical_quotient='2^63',quotient_width=32,expected='#DE vector0; no result committed'),
        legacy_86Box=dict(exe_sha256=core.sha((ROOT/'emulator52/86Box.exe').read_bytes()),marker=legacy.get('marker'),DE_count=legacy.get('DE_count'),verdict='DID_NOT_COMPLETE_EXTREME_CASE_NOT_A_PASS'),
        Z3=json.loads((OUT/'IDIV-DE-formal.json').read_text()),independent_ROM=regression or dict(passed=False,status='pending verification'),artifacts=files,
        policy=['Never count host termination, timeout or unfinished ROM as a passed #DE test','Use mathematical integers or an explicit overflow contract; SMT bvsdiv overflow wrap is not the mathematical quotient','Preserve DIV/IDIV and every #DE path when reusing post-success quotient/remainder relations','ROM must verify vector, saved fault EIP, unchanged operands, stack frame and IRETD continuation, plus a successful division control','No OS offsets, CPU costs, integration permissions or media changes are transferred'])
    frozen=store.publish(json.dumps(entry,sort_keys=True).encode());registry=SHARED/'registry.json'
    with lock(SHARED/'registry-writer.lock'):
        previous=json.loads(registry.read_text()) if registry.exists() else dict(format=1,issues={})
        history=previous['issues'].setdefault(ISSUE,dict(revisions=[]))
        if frozen['sha256'] not in [r['sha256'] for r in history['revisions']]:history['revisions'].append(frozen)
        history['current']=frozen;atomic_json(registry,previous)
    guide=f'''# IDIV INT64_MIN / -1 — limitación del instrumental / instrumentation limitation

Registro compartido: `{registry}`. Entrada inmutable: `{frozen['sha256']}`.

Con operandos de 32 bits, EDX:EAX=80000000:00000000 y ECX=FFFFFFFF,
el cociente matemático es 2^63 y no cabe en EAX con signo. El resultado esperado
es #DE vector 0. La terminación del anfitrión de Unicorn y una ROM incompleta
son fallos del instrumental, nunca pruebas aprobadas.

Regresión permanente: `{ROOT/'idiv_de_regression_v35.py'}`. La prueba Z3 usa
división matemática entera; evita confundir el wrap de bvsdiv con el cociente
real. La ROM independiente configura su propia IDT y comprueba vector, EIP,
operandos, pila, continuación IRETD y un control de división válida. Los resultados
solo acreditan los binarios y perfiles efectivamente registrados.

Los controles negativos permanentes están en `{ROOT/'test_idiv_regression_v35.py'}`.
Para repetir la ROM sin sobrescribir evidencia, seleccionar NT4_DE_ENGINE=private
y una etiqueta NT4_DE_RUN_TAG inédita. Instrucciones completas en
`{OUT/'INFORME-ES.md'}` y `{OUT/'REPORT-EN.md'}`. Cinco perfiles de una compilación
de 86Box no equivalen a cinco implementaciones independientes.

The immutable registry retains historical evidence and exact tool hashes.
Host crashes/timeouts are failures, not successful guest exceptions. Check the
mathematical quotient domain with Z3 and validate the architectural fault using
an independent IDT-based ROM. Keep original division instructions and all #DE
paths when exploiting relations after successful DIV/IDIV. Do not transfer NT4
offsets, costs, source-specific preconditions, integration approval or media.

Las referencias estrictas y las ISO de este proyecto permanecen intactas.
'''
    atomic_json(SHARED/'methodology.json',dict(issue=ISSUE,registry=str(registry),entry=frozen,NT4_regression=str(ROOT/'idiv_de_regression_v35.py')))
    targets=['nt4-386-audit','win2000-386-plan','xp386-port','xp486-cpuid','server2003-heterogeneous-v27','server2003-386-port','win98fe-386-audit','win98se-386-audit','winme-386-audit'];shared=[]
    for name in targets:
        project=ROOT.parent/name;assert project.is_dir();dest=project/'tooling-limitations'/ISSUE;dest.mkdir(parents=True,exist_ok=True)
        # Methodology copies are versioned by the immutable entry hash, so a
        # later registry update never overwrites a historical demonstration.
        doc=dest/('methodology-'+frozen['sha256'][:12]+'.md')
        if not doc.exists():doc.write_text(guide,encoding='utf-8')
        atomic_json(dest/'registry-link.json',dict(registry=str(registry),issue=ISSUE,immutable_entry=frozen,methodology=str(doc),media_or_optimizer_code_changed=False));shared.append(str(dest))
    atomic_json(OUT/'shared-tooling-registration.json',dict(passed=True,registry=str(registry),issue=ISSUE,entry=frozen,projects=shared,shared_via_local_files=True,external_messages_sent=False,media_changed=False));print('Shared instrumentation limitation registered in',len(shared),'projects',flush=True)
if __name__=='__main__':main()
