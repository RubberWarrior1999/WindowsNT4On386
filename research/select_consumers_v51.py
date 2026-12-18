"""Three existing consumers only: use source context to decide specific admission obligations."""
from v51_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
def main():
    selected=[('rpcrt4.dll',0x1111),('jet500.dll',0x1001b),('ole32.dll',0x2113c)]
    old=read(PREV/'native-RMW-triage.json');md=Cs(CS_ARCH_X86,CS_MODE_32);rows=[]
    for name,call in selected:
        entry=next(r for r in old['sites']if r['module']==name and r['call_rva']==call)
        path=REF/'consumer-images'/name
        if not path.exists():path=REF/'sources'/name
        assert sha(path)==entry['image_sha256'];image=pe(path.read_bytes());start=call-48;end=call+80
        ins=[dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in md.disasm(image.get_data(start,end-start),start)]
        rows.append(dict(module=name,call_rva=call,sha256=sha(path),source=str(path),
            exact_variants=[v for v in entry['variants']if v['exact_size']],source_context=ins,
            dynamic_frequency='Unknown; not inferred from presence in the source catalog',
            selection='Existing exact-length candidate; inspect object derivation and whole consumer before adding any new sites',
            disposition='Pending source-specific ownership, entry, exception and observer obligations'))
        print('\n',name,hex(call))
        for op in ins:print(hex(op['rva']),op['asm'])
    emit('three-native-consumers.json',dict(parent_catalog_sha256=sha(PREV/'native-RMW-triage.json'),
        original_sites_retained=17,selected_count=3,rows=rows,new_catalog_expansion=False,
        NT4_specific_certificates_required=True))
if __name__=='__main__':main()
