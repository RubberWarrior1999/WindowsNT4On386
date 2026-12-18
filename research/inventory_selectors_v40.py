from selector_performance_v40 import *
def main():
    prior=json.loads((OUT/'selector-inventory.json').read_text());rows=[]
    for r in prior['rows']:
        file=ROOT/'maxperf-v30/revision2/profile386/full'/r['module'];raw=file.read_bytes();pe=pefile.PE(data=raw);m=json.loads(file.with_name(file.name+'.json').read_text());pages=[];at=m['table_rva'];seen=set()
        while at:
            assert at not in seen and len(seen)<m['pages']+1;seen.add(at);page,count,nxt=struct.unpack('<III',pe.get_data(at,12));records=[]
            for n in range(count):
                pos=at+12+n*24;record=pe.get_data(pos,24);target,length=struct.unpack_from('<II',record);assert 0<length<=16
                records.append(dict(rva=target,record_rva=pos,length=length,replacement=record[8:8+length].hex(),record_bytes=record.hex(),original=pe.get_data(target,length).hex()))
            pages.append(dict(header_rva=at,page_rva=page,count=count,next=nxt,records=records));at=nxt
        assert len(pages)==m['pages'] and sum(p['count'] for p in pages)==m['sites']
        rows.append(dict(**r,file_size=len(raw),SizeOfImage=pe.OPTIONAL_HEADER.SizeOfImage,conditions=m.get('cpu_selection'),limits=m.get('limits'),state=dict(rva=m['state_rva'],reserved_bytes=64),table=dict(rva=m['table_rva'],headers_bytes=12*m['pages'],records_bytes=24*m['sites'],reserved_until_body=m['entry_rva']-m['table_rva'],pages=pages),body=dict(rva=m['entry_rva'],size=m['stub_size'],bytes=pe.get_data(m['entry_rva'],m['stub_size']).hex(),assembly=m['asm']),dependent_sites=m['early_rows'],initialization_costs={p['name']:dict(status='not-yet-measured-for-this-module-and-image',cycles=None) for p in PROFILES},profiles={p['name']:dict(payload_preparation='requires per-site contracts and actual local costs',production_eligible=False) for p in PROFILES}))
    atomic_json(OUT/'eleven-selector-inventory.json',dict(rows=rows,total_sites=sum(r['sites'] for r in rows),total_body_bytes=sum(r['body_bytes'] for r in rows),all_tables_parsed=True,missing_cost_is_unknown_not_zero=True));print('Eleven complete selector inventories',sum(r['sites'] for r in rows),'dependent sites',flush=True)
if __name__=='__main__':main()
