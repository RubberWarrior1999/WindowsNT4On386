"""Bind selected resident NT4 debug/breakpoint/page-fault entries, without delivery."""
from v58_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    folder=PARENT/'context-domain-profile386-r1/reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256']
    cap=Resident.__new__(Resident);cap.data=ram.read_bytes();base=int(meta['kernel_base'],16)
    source=REF/'sources/ntoskrnl.exe';stock=ROOT/'performance-v55/original-sources/ntoskrnl.exe';image=pe(source.read_bytes());orig=pe(stock.read_bytes());md=Cs(CS_ARCH_X86,CS_MODE_32)
    idt=struct.unpack('<I',cap.read(0xffdff038,4))[0];rows=[]
    for vector in [1,3,14]:
        gate=cap.read(idt+vector*8,8);lo,selector,attr,hi=struct.unpack('<4H',gate);PC=lo|(hi<<16);rva=PC-base
        raw=cap.read(PC,192);disk=image.get_data(rva,192);old=orig.get_data(rva,192)
        ops=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in md.disasm(raw,rva)]
        rows.append(dict(vector=vector,gate=gate.hex(),gate_type=(attr>>8)&15,gate_DPL=(attr>>13)&3,code_selector=selector,PC=PC,RVA=rva,
            resident_prefix_bytes=raw.hex(),disk_prefix_bytes=disk.hex(),stock_prefix_bytes=old.hex(),resident_disk_equal=raw==disk,disk_stock_equal=disk==old,
            instructions=ops,scope='Selected entry and first192bytes only; branch destinations and callees are not yet a complete handler certificate.'))
        print('Vector',vector,'RVA',hex(rva),'stock/disk/RAM',old==disk,raw==disk,flush=True)
        for i in ops[:30]:print(hex(i['RVA']),i['asm'],flush=True)
    emit('exceptions/selected-native-entry-prefixes.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),closed_RAM_sha256=sha(ram),
        reference_kernel_sha256=sha(source),stock_kernel_sha256=sha(stock),IDT=idt,kernel_base=base,entries=rows,
        selected_IDT_routes_not_guessed_from_symbols=True,no_injection_or_CPU_OS_test=True,
        native_CPL0_KD_TF_breakpoint_PF_recovery_not_certified_by_this_static_prefix=True,
        existing_CPL3_TF_evidence_not_transferred=True,no_admission=True))

if __name__=='__main__':main()
