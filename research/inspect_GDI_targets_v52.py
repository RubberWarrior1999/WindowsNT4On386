"""Target slices and write provenance for the 115 non-IAT computed edges."""
from v52_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_AC_WRITE,CS_GRP_JUMP,CS_GRP_CALL
from capstone.x86 import X86_OP_MEM,X86_OP_IMM
from collections import Counter,defaultdict

def main():
    source=REF/'consumer-images/gdi32.dll';image=pe(source.read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    census=read(OUT/'GDI-indirect-classification-r1.json');md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True
    ops=[]
    for section in image.sections:
        if section.Characteristics&0x20000000:ops.extend(op for op in md.disasm(section.get_data(),base+section.VirtualAddress)if op.id)
    index={op.address-base:i for i,op in enumerate(ops)}
    def record(op):return dict(rva=op.address-base,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str)
    slots={row['slot_rva']for row in census['sites']if row['category']=='ABSOLUTE_NON_IAT_SLOT'}
    writes=defaultdict(list)
    for op in ops:
        for arg in op.operands:
            if arg.type==X86_OP_MEM and arg.access&CS_AC_WRITE and not arg.mem.base and not arg.mem.index:
                slot=(arg.mem.disp&0xffffffff)-base
                if slot in slots:writes[slot].append(record(op))
    rows=[]
    for row in census['sites']:
        if row['category']=='PE_IMPORT_IAT':continue
        i=index[row['rva']];item=dict(row)
        item['linear_context_not_a_dominance_proof']=[record(op)for op in ops[max(0,i-14):i+4]]
        if row['category']=='ABSOLUTE_NON_IAT_SLOT':item['absolute_writers']=writes[row['slot_rva']]
        if row['category']=='INDEXED_ABSOLUTE_TABLE':
            table=(row['address_expression']['displacement']-base)&0xffffffff
            item['table_rva']=table
            try:item['first_40_table_words']=list(struct.unpack('<40I',image.get_data(table,160)))
            except (struct.error,ValueError):item['table_unavailable']=True
        rows.append(item)
    global_slots=[]
    for slot in sorted(slots):
        calls=[r for r in rows if r.get('slot_rva')==slot]
        global_slots.append(dict(slot_rva=slot,initial_value=calls[0]['initial_slot_value'],
            call_sites=[r['rva']for r in calls],absolute_writers=writes[slot]))
    groups=Counter((r['imported']['module'],r['imported']['name'])for r in census['sites']if r['category']=='PE_IMPORT_IAT')
    emit('GDI-non-IAT-slices-r1.json',dict(source_sha256=sha(source),sites=rows,global_slots=global_slots,
        IAT_groups=[dict(module=k[0],name=k[1],sites=v)for k,v in sorted(groups.items())],
        register_indirect_writes_to_slots_not_closed_by_absolute_scan=True,
        no_system_admission=True))
    print(json.dumps(dict(IAT_groups=[dict(module=k[0],name=k[1],sites=v)for k,v in sorted(groups.items())],
        global_slots=global_slots,indexed_tables=[dict(rva=r['rva'],table=r.get('table_rva'),context=r['linear_context_not_a_dominance_proof'])for r in rows if r['category']=='INDEXED_ABSOLUTE_TABLE'])),flush=True)

if __name__=='__main__':main()
