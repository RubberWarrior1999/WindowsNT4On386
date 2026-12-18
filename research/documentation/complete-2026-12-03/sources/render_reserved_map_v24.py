"""Standalone offline occupancy viewer and exact compact allocation ledger."""
from compact_graphics_v24 import *
import csv,html

def main():
    folder=ROOT/'reserved-space-v24';rows=[];modules=[];compact=json.loads((DEST/'manifest.json').read_text());bykey={m['module']:m for m in compact['modules']}
    for item in json.loads((folder/'summary.json').read_text())['modules']:
        key=item['module'];r=json.loads((folder/(key+'.json')).read_text());lo=r['reserved_start_rva'];hi=r['reserved_end_rva'];owner=['unclassified_reserved']*(hi-lo);labels=['unknown ownership']*(hi-lo)
        def mark(a,b,status,label):
            for at in range(max(a,lo),min(b,hi)):owner[at-lo]=status;labels[at-lo]=label
        for x in r['regions']:mark(x['start_rva'],x['end_rva'],x['status'],'; '.join(x['labels']))
        layers=[dict(name='386 broad prototype (native disk ownership retained)',occupancy=r['occupancy'],regions=r['regions'])]
        if key in bykey:
            m=bykey[key]
            for op in r['operations']:mark(op['stub_rva'],op['end_rva'],'active_code','original selector/native body or compatible operation; compact layer')
            for h in m['holes']:mark(h['start_rva'],h['end_rva'],'proven_free_private','private generated-body tail or producer terminal gap; scoped reference certificate')
            for a in m['allocations']:mark(a['start_rva'],a['end_rva'],'shared_data' if 'data' in a['kind'] or 'table' in a['kind'] else 'active_code',a['kind']+'; initialization only')
            regions=[];at=lo
            while at<hi:
                end=at+1
                while end<hi and owner[end-lo]==owner[at-lo] and labels[end-lo]==labels[at-lo]:end+=1
                regions.append(dict(module=key,start_rva=at,end_rva=end,bytes=end-at,status=owner[at-lo],labels=[labels[at-lo]]));at=end
            counts=dict(collections.Counter(owner));assert counts.get('proven_free_private',0)==m['remaining_bytes']
            layers.append(dict(name='Compact graphics R2: no file/image growth',occupancy=counts,regions=regions));rows.extend(dict(layer='compact-r2',**x) for x in regions)
        rows.extend(dict(layer='broad-prototype',**x) for x in r['regions'])
        modules.append(dict(module=key,reserved_start_rva=lo,reserved_end_rva=hi,reserved_bytes=hi-lo,original_all_CPU_counts=r['baseline_all_CPU_occupancy'],layers=layers,unresolved_indirect_sites=len(r['indirect_control_transfers']),all_indirect_references_proved=False))
    with (folder/'occupancy-layers.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=['layer','module','start_rva','end_rva','bytes','status','labels']);w.writeheader();w.writerows(rows)
    with (folder/'compact-edits.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=['module','rva','file_offset','bytes','original','replacement','kind']);w.writeheader()
        for m in compact['modules']:
            for e in m['edits']:w.writerow(dict(module=m['module'],**{k:e[k] for k in w.fieldnames if k!='module'}))
    (folder/'occupancy-layers.json').write_text(json.dumps(modules,indent=2)+'\n')
    payload=json.dumps(modules).replace('</','<'+chr(92)+'/')
    page='''<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>NT4: mapa del espacio reservado v24</title><style>
body{font:16px system-ui;background:#111925;color:#e5edf7;margin:2rem;max-width:1400px}h1{font-size:1.6rem}select,button{font:inherit;padding:.5rem;background:#243348;color:inherit;border:1px solid #59718e;border-radius:5px;margin:.3rem}.bar{display:flex;height:32px;background:#333;margin:1rem 0}.bar span{min-width:1px}table{border-collapse:collapse;width:100%;font-size:13px}td,th{padding:.4rem;text-align:left;border-bottom:1px solid #344459}code{white-space:nowrap}.active_code{background:#428ede}.shared_code{background:#50b6a3}.shared_data{background:#a88be4}.proven_free_private{background:#a5ce57}.potentially_obsolete{background:#d3a251}.unclassified_reserved{background:#788393}.legend{display:flex;flex-wrap:wrap;gap:1rem}.legend i{display:inline-block;width:14px;height:14px;margin-right:.3rem}#info{line-height:1.6}#scroll{max-height:60vh;overflow:auto}small{color:#bac7d8}</style>
<h1>NT4 v24 · Ocupación del espacio reservado</h1><p>Mapa local sin conexiones externas. La capa amplia mantiene separada la propiedad de la ruta nativa. La capa compacta reutiliza únicamente colas privadas de BSWAP y un hueco final del generador; el resto de rellenos continúa en cuarentena.</p>
<select id="module"></select><select id="layer"></select><div class="legend" id="legend"></div><div id="info"></div><div class="bar" id="bar"></div><small>RVA y rangos semiabiertos [inicio, fin). El ancho representa bytes; pase el cursor para ver cada región.</small><div id="scroll"><table><thead><tr><th>Inicio RVA</th><th>Fin RVA</th><th>Bytes</th><th>Clase</th><th>Uso / prueba pendiente</th></tr></thead><tbody id="rows"></tbody></table></div><script>
const data=PAYLOAD,colors={active_code:'Código activo',shared_code:'Código compartido',shared_data:'Datos compartidos',proven_free_private:'Libre privado certificado',potentially_obsolete:'Potencialmente obsoleto',unclassified_reserved:'Propiedad sin resolver'};
const el=id=>document.getElementById(id),hex=x=>'0x'+x.toString(16),esc=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('"','&quot;');
el('legend').innerHTML=Object.entries(colors).map(([k,v])=>`<span><i class="${k}"></i>${v}</span>`).join('');
data.forEach((m,i)=>el('module').add(new Option(m.module,i)));
function change(){const m=data[+el('module').value];el('layer').innerHTML='';m.layers.forEach((v,i)=>el('layer').add(new Option(v.name,i)));draw()}
function draw(){const m=data[+el('module').value],l=m.layers[+el('layer').value];el('info').textContent=`${m.reserved_bytes.toLocaleString()} bytes reservados. ${m.unresolved_indirect_sites} transferencias indirectas censadas; no se declara resuelta la totalidad del módulo. `+Object.entries(l.occupancy).map(([k,v])=>(colors[k]||k)+': '+v).join(' · ');el('bar').innerHTML=l.regions.map(r=>`<span class="${r.status}" style="width:${100*r.bytes/m.reserved_bytes}%" title="${hex(r.start_rva)}–${hex(r.end_rva)}: ${r.bytes} bytes; ${esc(r.labels.join('; '))}"></span>`).join('');el('rows').innerHTML=l.regions.map(r=>`<tr><td><code>${hex(r.start_rva)}</code></td><td><code>${hex(r.end_rva)}</code></td><td>${r.bytes}</td><td>${colors[r.status]||r.status}</td><td>${esc(r.labels.join('; '))}</td></tr>`).join('')}
el('module').onchange=change;el('layer').onchange=draw;change();</script></html>'''.replace('PAYLOAD',payload)
    (folder/'mapa-ocupacion.html').write_text(page,encoding='utf-8');print('Offline map, allocation layers and exact-byte CSV written',flush=True)

if __name__=='__main__':main()
