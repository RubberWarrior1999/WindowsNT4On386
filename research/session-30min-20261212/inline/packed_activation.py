"""Place guarded activation records in their existing PE extent and execute original table reader.
In-memory only; compare byte and effect traces against the sequential model.
"""
from dispatch_model import *
import itertools,unicorn
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_WRITE,UC_HOOK_CODE
from unicorn.x86_const import *

def machine(im,profile,selected):
    # Execute from TEST EAX,EAX immediately following the original CPU selector.
    # The selector result is an explicit independent input, not inferred from Unicorn.
    start,finish=0x128f33,0x128f7b
    base=BASE[WIN];state=0x1283c0
    raw=im.get_memory_mapped_image()
    assert raw[start:finish].hex()=='85c0743dfc8db3008412008b4e048d7e0c515689fa8d77088b4f048b3f01dff3a489d75e5983c718ff4508e2e48b760885f6740401deebd3c7450001000000eb07c7450002000000'
    assert raw[state:state+12]==bytes(12)
    u=Uc(UC_ARCH_X86,UC_MODE_32)
    stack=0x500000
    u.mem_map(stack-0x1000,0x1000)
    u.mem_map(base,(len(raw)+4095)&~4095)
    u.mem_write(base,raw)
    for k,v in [(UC_X86_REG_ESP,stack),(UC_X86_REG_EBX,base),(UC_X86_REG_EBP,base+state),(UC_X86_REG_EAX,int(selected)),(UC_X86_REG_EFLAGS,0x602)]:
        u.reg_write(k,v)
    writes=[];headers=[];counter=[]
    def trace(u,access,addr,size,value,user):
        if stack-8<=addr<stack:
            assert size==4
            return
        assert base<=addr<base+len(raw)
        if addr-base in [state,state+8]:
            assert size==4
            counter.append([addr-base,value])
            return
        assert size==1
        writes.append((addr-base,value))
    def visit(u,addr,size,user):
        headers.append(u.reg_read(UC_X86_REG_ESI)-base)
    u.hook_add(UC_HOOK_MEM_WRITE,trace)
    u.hook_add(UC_HOOK_CODE,visit,begin=base+0x128f3e,end=base+0x128f3e)
    u.emu_start(base+start,base+finish,count=10000)
    assert u.reg_read(UC_X86_REG_EIP)==base+finish and u.reg_read(UC_X86_REG_ESP)==stack
    actual=bytes(u.mem_read(base,len(raw)))
    expected=overlay(im,profile) if selected else bytearray(raw)
    struct.pack_into('<I',expected,state,1 if selected else 2)
    struct.pack_into('<I',expected,state+8,97 if selected else 0)
    assert actual==expected
    expect=[(r['target_RVA']+i,b) for r in profile['rows'] for i,b in enumerate(bytes.fromhex(r['replacement']))] if selected else []
    assert writes==expect
    assert headers==([p['header_RVA'] for p in profile['pages']] if selected else [])
    assert counter==([[state+8,i] for i in range(1,98)]+[[state,1]] if selected else [[state,2]])
    return dict(selector_EAX=int(selected),final_state=1 if selected else 2,executed_pages=len(headers),executed_records=97 if selected else 0,ordered_target_byte_writes=len(writes),ordered_writes_sha256=digest(json.dumps(writes).encode()),all_mapped_bytes_match_model=True,stack_balanced=True,termination_RVA=finish)

def block_size(count):return 12+24*count

def layouts(im,old,linear):
    # Bounded permutation family. 3 consecutive groups with counts 1+1+3
    # occupy the new six-record group's exact 156 B. The displaced three-record
    # group occupies the former three-record site. Two one-record groups plus
    # the new four-record group take up the old seven-record extent (180 B).
    # Physical address may differ from logical order. ESI follows stored pointers.
    entry=im.OPTIONAL_HEADER.AddressOfEntryPoint
    begin=old['start_RVA']
    data={};loc={p['page_RVA']:p['header_RVA'] for p in old['pages']}
    original=im.get_data(begin,entry-begin)
    cursor=0
    for p in old['pages']:
        page,n,nxt=struct.unpack_from('<III',linear,cursor)
        assert page==p['page_RVA']
        data[page]=linear[cursor+12:cursor+block_size(n)]
        cursor+=block_size(n)
    assert cursor==len(original)
    order=list(loc)
    first,last=0xc3000,0x128000
    assert len(data[first])==6*24 and len(data[last])==4*24
    for i in range(1,len(order)-2):
        run=order[i:i+3]
        if first in run or last in run or sorted(len(data[k]) for k in run)!=[24,24,72]:continue
        move=next(k for k in run if len(data[k])==72)
        for tail in itertools.permutations([k for k in run if k!=move]+[last]):
            position=loc.copy()
            position[first]=loc[run[0]]
            position[move]=loc[first]
            at=loc[last]
            for k in tail:
                position[k]=at
                at+=12+len(data[k])
            assert at==entry
            stream=bytearray(len(original));coverage=set()
            for j,k in enumerate(order):
                at=position[k]-begin
                nxt=position[order[j+1]] if j<len(order)-1 else 0
                blob=struct.pack('<III',k,len(data[k])//24,nxt)+data[k]
                footprint=set(range(at,at+len(blob)))
                assert not coverage&footprint
                coverage|=footprint
                stream[at:at+len(blob)]=blob
            assert len(stream)==len(original)==len(coverage)
            differences=sum(x!=y for x,y in zip(stream,original))
            yield differences,run,tail,position,stream

def main():
    path=ROOT/'boolean-v25/full/up-win32k.sys'
    base=path.read_bytes();im=pe(base)
    old=parse_table(im,0x128400)
    inv=read(HERE/'top10.json')
    rows=[r for r in inv['rows'] if r['rank'] in [4,7,9]]
    linear,added,deleted=compile_layout(rows,im,old)
    prev=read(HERE/'dispatch-model.json')
    assert digest(base)==prev['template_sha256'] and digest(linear)==prev['stored_table_sha256']
    begin=old['start_RVA'];off=im.get_offset_from_rva(begin)
    def emit_buffer(stream):
        result=bytearray(base)
        result[off:off+len(stream)]=stream
        ck=im.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
        struct.pack_into('<I',result,ck,pe(bytes(result)).generate_checksum())
        return bytes(result)
    contiguous=emit_buffer(linear)
    assert digest(contiguous)==prev['hypothetical_template_sha256']
    choices=list(layouts(im,old,linear))
    assert choices
    cost,run,tail,position,stream=min(choices,key=lambda x:x[0])
    packed=emit_buffer(stream)
    check=pe(packed)
    assert check.verify_checksum() and lock_slots(check)==lock_slots(im)
    p1=parse_table(pe(contiguous),begin);p2=parse_table(check,begin)
    assert len(p1['rows'])==len(p2['rows'])==97
    assert [p['page_RVA'] for p in p2['pages']]==[p['page_RVA'] for p in old['pages']]
    assert [p['header_RVA'] for p in p2['pages']]==list(position.values())
    def payload(p):return [(r['target_RVA'],r['size'],r['reference'],r['replacement'])for r in p['rows']]
    assert payload(p1)==payload(p2)
    diff=[n for n,(a,b) in enumerate(zip(base,packed)) if a!=b]
    assert len(diff)<prev['changed_PE_bytes_including_checksum']
    shifted=[dict(page=p['page_RVA'],old_header=p['header_RVA'],new_header=q['header_RVA']) for p,q in zip(old['pages'],p2['pages']) if p['header_RVA']!=q['header_RVA']]
    outside=[]
    for e in shifted:
        for value in [e['old_header'],e['old_header']+BASE[WIN]]:
            for m in re.finditer(re.escape(struct.pack('<I',value)),base):
                if not off<=m.start()<off+len(stream):outside.append([m.start(),value])
    assert not outside
    results={}
    for name,data,profile in [('original',base,old),('contiguous',contiguous,p1),('repacked',packed,p2)]:
        image=pe(data)
        results[name]=[machine(image,profile,selected) for selected in [False,True]]
    assert results['contiguous']==results['repacked']
    assert results['original'][0]==results['repacked'][0]
    report=dict(script_sha256=sha(Path(__file__)),dispatch_report_sha256=sha(HERE/'dispatch-model.json'),original_PE_sha256=digest(base),repacked_hypothetical_PE_sha256=digest(packed),table_sha256=digest(stream),same_PE_size=len(packed),table_bytes=len(stream),change_count_in_table=cost,PE_bytes_changed=len(diff),PE_checksum_valid=True,all_LOCK_slots_unchanged=True,logical_order_identical_to_contiguous_model=True,templates_examined=len(choices),search_space='All contiguous physical triples of eligible page counts {1,1,3} plus all six permutations of tail slots {1,1,4}. Minimize table-byte differences only within that family.',run=run,tail=tail,shifted=shifted,outside_raw_references_to_displaced_headers=outside,trace=results,unicorn=unicorn.__version__,limits=['Execution starts at TEST EAX,EAX after the CPU compatibility call and stops before final POPAD/POPFD. No actual detection or operating-system admission.','All original entry addresses, PE size, LOCK metadata, 34 groups and 97 initialization records preserved; 3 record targets differ in the model. Header locations may be nonmonotonic. External parsers and callers into old starts require review.','The host emulator uses a flat memory test map; native permissions, MM exceptions and asynchronous events remain outside this result. No executable persisted.'])
    output('packed-activation.json',report)
    print('choices',len(choices),'changed',len(diff),'shifted',len(shifted),'results',[(name,[r['ordered_target_byte_writes'] for r in group])for name,group in results.items()])
if __name__=='__main__':main()
