"""Format and verify the bilingual record from read-only collected evidence."""
from pathlib import Path
import json,csv,sys,hashlib,shutil,re,html,zipfile,collections
OUT=Path(__file__).resolve().parent;ROOT=OUT.parent
sys.path[:0]=[str(ROOT.parent/'xp486-cpuid/tools/python'),str(ROOT/'tools/python')]
import pefile
csv.field_size_limit(16*1024*1024)
def read(p):return json.loads(p.read_text(encoding='utf-8'))
def hx(n):return f'0x{n:X}'
def table(headers,rows):return '\n'.join(['| '+' | '.join(headers)+' |','| '+' | '.join(['---']*len(headers))+' |']+['| '+' | '.join(str(v) for v in r)+' |' for r in rows])
def write(p,s):p.write_text(s,encoding='utf-8')
def dump(p,x):write(p,json.dumps(x,ensure_ascii=False,indent=2)+'\n')
def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
order=['source','installer','v2','v2b','v2c','v3','v3b','v4','v4b','v5','v6','v7','v8','v9','v10','v11','v12']
media=sorted(read(OUT/'catalog/iso-inventory.json'),key=lambda x:order.index(x['version']))
sites=read(OUT/'catalog/instruction-sites.json');summary=read(OUT/'catalog/audit-summary.json')
layouts=read(OUT/'catalog/kernel-layouts.json')
physical=list(csv.DictReader((OUT/'catalog/physical-patch-sites.csv').open(encoding='utf-8-sig')))
shutil.copy2(ROOT/'INFORME.txt',OUT/'evidence/INFORME-inicial.txt')
for stage in ['candidate-stage1','kernel-386-v11-base']:
    target=OUT/'evidence/manifests'/stage;target.mkdir(exist_ok=True)
    for p in (ROOT/stage).glob('*'):
        if p.suffix in ['.asm','.json']:shutil.copy2(p,target/p.name)

iso_rows=[[x['version'],x['filename'],f"{x['size_bytes']:,}",f"`{x['sha256']}`"] for x in media]
hook_rows=[]
labels={'gate':('Rechazo CPU (RVA)','CPU rejection (RVA)'), 'hook':('Hook #UD (RVA)',' #UD hook (RVA)'),
 'ret':('Retorno nativo (RVA)','Native return (RVA)'), 'fallback':('Fallback kernel (RVA)','Kernel fallback (RVA)'),
 'fallthrough':('Flujo usuario original (RVA)','Original user path (RVA)'),
 'shim_rva':('Shim v2c–v12 (RVA)','v2c–v12 shim (RVA)'), 'page_fault_entry':('Entrada PF (RVA)','PF entry (RVA)'),
 'module_list_rva':('Lista de módulos (RVA)','Module list (RVA)'), 'cow_wrapper_rva':('Wrapper COW v11/v12 (RVA)','v11/v12 COW wrapper (RVA)'),
 'cow_pf_call_rva':('CALL de KiPageFault (RVA)','KiPageFault CALL (RVA)'), 'cow_native_mm_rva':('MmAccessFault (RVA)','MmAccessFault (RVA)'),
 'vga_dispatch_rva':('Dispatcher VGA v12 (RVA)','v12 VGA dispatcher (RVA)')}
man={n:read(OUT/'evidence/manifests/v12'/(n+'.manifest.json')) for n in ['ntoskrnl.exe','ntkrnlmp.exe']}
for key in labels:
    hook_rows.append((key,[hx(m['config'][key] if key in m['config'] else m[key]) for m in man.values()]))
v12phys={(x['binary'],x['site']):x for x in physical if x['iso_version']=='v12'}
layoutrows=[]
for version in order:
    if version in ['source','installer']:continue
    row=[version]
    for name in man:
        lay=next(x for x in layouts if x['version']==version and x['binary']==name)
        entry=next(x for x in physical if x['iso_version']==version and x['binary']==name and x['site']=='invalid_opcode_hook')
        b=bytes.fromhex(entry['actual_bytes']);target=int(entry['rva'],16)+5+int.from_bytes(b[1:5],'little',signed=True)
        row += [hx(target),lay['reloc_rva']]
    layoutrows.append(row)
mods=collections.Counter(x['module'] for x in sites)
module_first={'ntoskrnl.exe':'v2c (manifest v2)','ntkrnlmp.exe':'v2c (manifest v2)','ntdll.dll':'v3: 7; v5: +2',
 'ntfs.sys':'v4','kernel32.dll':'v6','win32k.sys':'v8','csrsrv.dll':'v9','vga.dll':'v12'}
modrows=[]
for module,count in sorted(mods.items()):
    ops=collections.Counter(x['operation'] for x in sites if x['module']==module)
    modrows.append([module,count,', '.join(f'{v} {k.upper()}' for k,v in sorted(ops.items())),module_first[module]])
testrows=[]
for version in ['v2','v3','v3b','v4','v5','v6','v7','v8','v9','v10','v11','v12']:
    d=read(OUT/'evidence/reports'/f'kernel-386-{version}-tests.json')
    instr=sum(x['cases'] for x in d)
    full=sum(x['cases'] for x in read(OUT/'evidence/reports'/f'kernel-386-{version}-interlocked-tests.json')) if (OUT/'evidence/reports'/f'kernel-386-{version}-interlocked-tests.json').exists() else 0
    cow=sum(x['cases'] for x in read(OUT/'evidence/reports'/f'kernel-386-{version}-cow-tests.json')) if (OUT/'evidence/reports'/f'kernel-386-{version}-cow-tests.json').exists() else 0
    testrows.append([version,instr,full,cow,instr+full+cow])
for lang,name in [('es','PARCHE-NT4-386-ES.md'),('en','NT4-386-PATCH-EN.md')]:
    es=lang=='es';p=OUT/name;s=p.read_text(encoding='utf-8')
    tables={
      'ISO_TABLE':table(['Versión' if es else 'Version','Archivo' if es else 'File','Bytes','SHA-256'],iso_rows),
      'HOOK_TABLE':table(['Campo' if es else 'Field','NTOSKRNL UP','NTKRNLMP (1 CPU)'],[[labels[k][0 if es else 1],*v] for k,v in hook_rows])+'\n\n'+table(['Sitio v12 / v12 site','UP: original -> v12','MP: original -> v12'],
           [[label,*[f"`{v12phys[(n,label)]['original_bytes']}` -> `{v12phys[(n,label)]['actual_bytes']}`" for n in man]] for label in ['cpu_gate','invalid_opcode_hook','page_fault_call']]),
      'LAYOUT_TABLE':table(['Versión' if es else 'Version','UP #UD target RVA','UP reloc RVA','MP #UD target RVA','MP reloc RVA'],layoutrows),
      'MODULE_TABLE':table(['Módulo' if es else 'Module','Sitios/formas' if es else 'Sites/forms','Operaciones' if es else 'Operations','Introducción' if es else 'Introduction'],modrows)+'\n\n'+('Total: **409 formas distintas**, 318 cubiertas por UP y 211 por MP; 120 formas externas son comunes a ambos.' if es else 'Total: **409 distinct forms**, 318 covered by UP and 211 by MP; 120 external forms are shared.'),
      'TEST_TABLE':table(['Versión' if es else 'Version','Instrucciones' if es else 'Instructions','KERNEL32 completo' if es else 'Full KERNEL32','COW/ABI','Cobertura total' if es else 'Total coverage'],testrows)}
    for key,value in tables.items():
        token='[['+key+']]';start='<!-- '+key+' -->';end='<!-- /'+key+' -->'
        if token in s:s=s.replace(token,start+'\n'+value+'\n'+end)
        elif start in s:s=re.sub(re.escape(start)+r'.*?'+re.escape(end),lambda _:start+'\n'+value+'\n'+end,s,flags=re.S)
        else:raise AssertionError((name,key,'missing table location'))
    # NT ARC paths contain one backslash, even inside inline code.
    s=s.replace('partition(1)\\\\WINNT','partition(1)\\WINNT').replace('\\\\Windows\\\\ApiPort','\\Windows\\ApiPort')
    assert '[[' not in s;write(p,s)

# Exact auxiliary changes that are not instruction-dispatch sites.
orig=(ROOT/'reports/oleacc-copy/oleaccrc.dl_').read_bytes();fixed=(ROOT/'reports/oleacc-copy/fixed/oleaccrc.dll').read_bytes()
pe=pefile.PE(data=fixed);off=pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
assert fixed[:off]==orig[:off] and fixed[off+4:]==orig[off+4:]
probes=read(OUT/'evidence/reports/winlogon-diagnostic-prepared.json')
wdata=(ROOT/'reports/winsrv-analysis/winlogon.exe').read_bytes();wp=pefile.PE(data=wdata);base=wp.OPTIONAL_HEADER.ImageBase
additional={'grldr':read(OUT/'evidence/reports/grub-386-atapi.json'),
    'oleaccrc_checksum':{'file_offset':hx(off),'original_bytes':orig[off:off+4].hex(' '),'replacement_bytes':fixed[off:off+4].hex(' '),
                        'original_sha256':hashlib.sha256(orig).hexdigest(),'fixed_sha256':hashlib.sha256(fixed).hexdigest()},
    'winlogon_diagnostic_probes':[], 'winlogon_hold':{'va':probes['held_reboot_site'],
        'file_offset':hx(wp.get_offset_from_rva(int(probes['held_reboot_site'],16)-base)),
        'original_bytes':'ff 15 b4 e5 01 01','replacement_bytes':'eb fe 90 90 90 90','release_patch':False}}
for x in probes['patches']:
    va=int(x['site'],16);target=int(x['probe'],16)-base;rva=va-base
    assert wp.get_data(rva,6).hex()==x['original']
    code=b'\xe9'+(target-rva-5).to_bytes(4,'little',signed=True)+b'\x90'
    additional['winlogon_diagnostic_probes'].append({'va':x['site'],'rva':hx(rva),'file_offset':hx(wp.get_offset_from_rva(rva)),
                                                  'probe_rva':hx(target),'probe_va':x['probe'],'original_bytes':x['original'],'replacement_bytes':code.hex(' '),'release_patch':False})
dump(OUT/'catalog/additional-patches.json',additional)
md='# Cambios adicionales / Additional patches\n\n'
md+='Estos cambios se distinguen del catálogo de instrucciones emuladas. / These changes are separate from the emulated-instruction catalog.\n\n'
md+='## GRLDR — disco auxiliar / auxiliary disk\n\n'+table(['File offset','Original bytes','Patched bytes'],[
    ['0x4759','`66 0f ca`','`e8 24 e3`'],['0x2A80','helper cave','`9c 86 f2 66 c1 ca 10 86 f2 9d c3`']])+'\n\n'
md+='## OLEACCRC.DLL — v4b\n\n'+table(['PE file offset','Original CheckSum bytes','Corrected bytes'],[[hx(off),orig[off:off+4].hex(' '),fixed[off:off+4].hex(' ')]])+'\n\n'
md+='El CAB del CD se reemplaza; el DLL solo cambia este campo. / The CD CAB is replaced; only this field changes in the DLL.\n\n'
md+='## Winlogon — solo diagnóstico / diagnostic only\n\n'
md+=table(['VA','RVA','PE file offset','Original','Replacement','Probe RVA'],[[x['va'],x['rva'],x['file_offset'],x['original_bytes'],x['replacement_bytes'],x['probe_rva']] for x in additional['winlogon_diagnostic_probes']])+'\n\n'
hold=additional['winlogon_hold'];md+=f"Reboot hold: VA `{hold['va']}`, file offset `{hold['file_offset']}`: `ff 15 b4 e5 01 01` -> `eb fe 90 90 90 90`.\n\n"
md+='Las sondas llaman a las API originales; tabla VA 0x01033100, marcadores iniciales FE. No se incluyen en v12. / Probes call original APIs; table VA 0x01033100, initial FE markers. Not included in v12.\n\n'
md+='## CMOS y menú / CMOS and menu\n\n'
md+='Los cambios byte a byte de geometría están en [install-disk-cmos.json](../evidence/reports/install-disk-cmos.json). El menú y sus hashes antes/después están en [installed-nt-boot-fix.json](../evidence/reports/installed-nt-boot-fix.json). / Geometry changes and menu before/after hashes are retained in those reports.\n\n'
md+='## Kernel payload areas by manifest\n\n'
areas=[]
for version in ['v2','v3','v3b','v4','v5','v6','v7','v8','v9','v10','v11','v12']:
    for name in man:
        m=read(OUT/'evidence/manifests'/version/(name+'.manifest.json'))
        areas.append([version+' (v2c)' if version=='v2' else version,name,hx(m['shim_rva']),m['shim_size'],hx(m['relocation_rva']),
                      hx(m['cow_wrapper_rva']) if 'cow_wrapper_rva' in m else '',hx(m['vga_dispatch_rva']) if 'vga_dispatch_rva' in m else '',m['output_sha256']])
md+=table(['Version','Kernel','Shim RVA','Manifest shim bytes','Reloc RVA','COW wrapper RVA','VGA dispatcher RVA','SHA-256'],areas)+'\n\n'
md+='Manifest shim size is its recorded region, not the whole file. v12 retains that region and adds a separate 832-byte VGA dispatcher. COW code is 154 bytes within a 192-byte allocation.\n'
write(OUT/'catalog/ADDITIONAL-PATCHES.md',md)

# Verify the complete binary differences can reconstruct every kernel payload.
reconstructed=0
for iso in media:
    if iso['version'] in ['source','installer']:continue
    for name in man:
        original=(ROOT/'nt4alive-original'/name).read_bytes();actual=bytearray(original)
        for row in csv.DictReader((OUT/'catalog/binary-diffs'/f"{iso['version']}-{name}.csv").open(encoding='utf-8-sig')):
            at=int(row['file_offset'],16);old=bytes.fromhex(row['original_hex']);new=bytes.fromhex(row['patched_hex'])
            assert original[at:at+len(old)]==old
            if at==len(actual):actual.extend(new)
            else:actual[at:at+len(new)]=new
        p=iso['payloads'][name];assert len(actual)==p['size_bytes'] and hashlib.sha256(actual).hexdigest()==p['sha256']
        reconstructed+=1

# Small safe Markdown renderer for the exact generated document subset; no scripts.
def inline(s):
    # Tokenize generated images, links and inline code before HTML escaping.
    tokens=[]
    def save(value):tokens.append(value);return '\x00'+str(len(tokens)-1)+'\x00'
    s=re.sub(r'!\[([^\]]*)\]\(([^)]+)\)',lambda m:save('<img alt="'+html.escape(m[1],quote=True)+'" src="'+html.escape(m[2],quote=True)+'">'),s)
    s=re.sub(r'\[([^\]]+)\]\(([^)]+)\)',lambda m:save('<a href="'+html.escape(m[2].replace('.md','.html'),quote=True)+'">'+html.escape(m[1])+'</a>') if m[2].endswith('.md') else save('<a href="'+html.escape(m[2],quote=True)+'">'+html.escape(m[1])+'</a>'),s)
    s=re.sub(r'`([^`]+)`',lambda m:save('<code>'+html.escape(m[1])+'</code>'),s)
    s=html.escape(s);s=re.sub(r'\*\*([^*]+)\*\*',r'<strong>\1</strong>',s)
    return re.sub('\x00(\\d+)\x00',lambda m:tokens[int(m[1])],s)
def render(text,lang):
    lines=text.splitlines();parts=[];i=0
    while i<len(lines):
        line=lines[i]
        if not line.strip() or line.startswith('<!--'):i+=1;continue
        if line.startswith('```'):
            i+=1;code=[]
            while i<len(lines) and not lines[i].startswith('```'):code.append(lines[i]);i+=1
            parts.append('<pre><code>'+html.escape('\n'.join(code))+'</code></pre>');i+=1;continue
        if line.startswith('|'):
            tbl=[]
            while i<len(lines) and lines[i].startswith('|'):
                cells=[x.strip() for x in lines[i].strip().strip('|').split('|')]
                if not all(re.fullmatch(r'[-: ]+',x) for x in cells):tbl.append(cells)
                i+=1
            parts.append('<div class="table"><table><thead><tr>'+''.join('<th>'+inline(x)+'</th>' for x in tbl[0])+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+inline(x)+'</td>' for x in row)+'</tr>' for row in tbl[1:])+'</tbody></table></div>');continue
        m=re.match(r'^(#{1,6}) (.*)',line)
        if m:parts.append(f'<h{len(m[1])}>'+inline(m[2])+f'</h{len(m[1])}>');i+=1;continue
        if re.match(r'^(- |\d+\. )',line):
            ordered=bool(re.match(r'^\d+\. ',line));tag='ol' if ordered else 'ul';items=[]
            while i<len(lines) and re.match(r'^(- |\d+\. )',lines[i]):items.append(re.sub(r'^(- |\d+\. )','',lines[i]));i+=1
            parts.append('<'+tag+'>'+''.join('<li>'+inline(x)+'</li>' for x in items)+'</'+tag+'>');continue
        paragraph=[line];i+=1
        while i<len(lines) and lines[i].strip() and not re.match(r'^(#|\||```|<!--|- |\d+\. )',lines[i]):paragraph.append(lines[i]);i+=1
        parts.append('<p>'+inline(' '.join(paragraph))+'</p>')
    css='body{font:16px/1.6 system-ui,sans-serif;color:#142330;background:#fff;margin:0 auto;padding:40px 24px;max-width:1120px}h1{font-size:2.1rem;line-height:1.2}h2{margin-top:2.5rem;border-bottom:2px solid #d5e2ee;padding-bottom:.3rem}h3{margin-top:1.8rem}a{color:#064f92}pre{background:#eef3f7;padding:18px;overflow:auto;border-radius:8px}code{font-size:.86em;overflow-wrap:anywhere}.table{overflow:auto}table{border-collapse:collapse;width:100%;font-size:.85rem}th,td{border:1px solid #cdd8e1;text-align:left;padding:7px 9px;vertical-align:top}th{background:#e8f0f7}tr:nth-child(even){background:#f7fafc}img{display:block;max-width:100%;height:auto;border:1px solid #ccd6df;margin:24px auto}@media print{body{padding:0;font-size:11px;max-width:none}a{color:inherit}.table{overflow:visible}h2,h3{break-after:avoid}tr,img,pre{break-inside:avoid}}'
    return '<!doctype html><html lang="'+lang+'"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+html.escape(lines[0].lstrip('# '))+'</title><style>'+css+'</style><body>'+''.join(parts)+'</body></html>'
for name in ['PARCHE-NT4-386-ES.md','NT4-386-PATCH-EN.md','catalog/INSTRUCTION-CATALOG.md','catalog/ADDITIONAL-PATCHES.md']:
    p=OUT/name;write(p.with_suffix('.html'),render(p.read_text(encoding='utf-8'),'es' if '-ES.' in name else 'en'))

write(OUT/'README.md','# NT4 / 386 — documentación / documentation\n\n'+
 '- [Español — manual completo](PARCHE-NT4-386-ES.md) · [HTML](PARCHE-NT4-386-ES.html)\n'+
 '- [English — complete manual](NT4-386-PATCH-EN.md) · [HTML](NT4-386-PATCH-EN.html)\n'+
 '- [409 instruction sites / sitios](catalog/INSTRUCTION-CATALOG.md) · [CSV](catalog/instruction-sites.csv)\n'+
 '- [17 ISO inventory / inventario de ISO](catalog/iso-inventory.csv)\n'+
 '- [Physical patch sites / sitios físicos](catalog/physical-patch-sites.csv)\n'+
 '- [Additional patches / cambios adicionales](catalog/ADDITIONAL-PATCHES.md)\n\n'+
 'Evidence copies, manifests and scripts accompany the manuals. Earlier stage reports describe their own capture time; the final desktop observation is separate. ISO/disk/Windows executable files are not included.\n\n'+
 'Las copias de scripts son evidencia para revisión, no un árbol de construcción autocontenido. / Script copies are review evidence, not a self-contained build tree.\n')
missing=[];checked=0
for p in list(OUT.glob('*.md'))+list((OUT/'catalog').glob('*.md')):
    text=p.read_text(encoding='utf-8');assert '[[' not in text
    for link in re.findall(r'!?\[[^\]]*\]\(([^)]+)\)',text):
        if link.startswith(('https://','http://')):continue
        checked+=1
        if not (p.parent/link).exists():missing.append([str(p.relative_to(OUT)),link])
assert not missing,missing
for p in OUT.rglob('*.html'):
    for link in re.findall(r'(?:href|src)="([^"]+)"',p.read_text(encoding='utf-8')):
        if link.startswith(('https://','http://')):continue
        assert (p.parent/html.unescape(link)).exists(),(p,link)
assert len(sites)==409 and len(media)==17
assert summary['operations']=={'xadd':273,'cmpxchg':96,'invlpg':24,'bswap':16}
assert testrows[-1][-1]==9510
validation={'manuals':['PARCHE-NT4-386-ES.md','NT4-386-PATCH-EN.md'],'iso_count':17,'instruction_forms':409,
 'kernel_payloads_reconstructed_from_full_binary_diffs':reconstructed,'local_markdown_links_checked':checked,
 'missing_local_links':missing,'html_local_links_valid':True,'matching_generated_tables_in_both_languages':True,
 'all_document_placeholders_resolved':True,'final_test_coverage_count':9510,
 'note':'Read-only audit and documentation. No ISA tests rerun and no active VM/media modifications.'}
dump(OUT/'validation-report.json',validation)
files=sorted(p for p in OUT.rglob('*') if p.is_file() and p.name!='SHA256SUMS.txt' and '__pycache__' not in p.parts)
write(OUT/'SHA256SUMS.txt','\n'.join(digest(p)+'  '+str(p.relative_to(OUT)).replace('\\','/') for p in files)+'\n')
zip_path=ROOT.parent/'NT4-386 - Documentacion ES y EN.zip'
with zipfile.ZipFile(zip_path,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    for p in sorted(OUT.rglob('*')):
        if p.is_file() and '__pycache__' not in p.parts:z.write(p,'NT4-386-documentation/'+str(p.relative_to(OUT)))
print(json.dumps(validation,ensure_ascii=False));print('ZIP',zip_path,zip_path.stat().st_size)
