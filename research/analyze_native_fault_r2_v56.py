"""Compare captured raw faults with source frontiers and an independent normal oracle."""
from v56_common import *
from native_fault_rom_v55 import BODIES
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn.x86_const import *

REGS=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]
def oracle(c,previous_words=None):
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0,0x400000)
    if previous_words is not None:u.mem_write(0x200000,struct.pack('<2I',*previous_words))
    kernel=pe((REF/'sources/ntoskrnl.exe').read_bytes());at,rva,size=BODIES[c['kind']]
    u.mem_write(at,kernel.get_data(rva,size));kind=c['kind'];ecx=0x12345678;edx=0x260000;args=[]
    def w(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
    if kind in ['pop','push']:
        w(c['head'],0x270000 if kind=='push'else c['node']);w(c['head']+4,2);w(c['node'],0x270000)
        ecx=c['head'];edx=c['node']if kind=='push'else 0x260000
        if kind=='push':args=[0x260000]
    elif kind=='compare':
        for a,v in[(c['target'],0x0123456789abcdef),(c['desired'],0x2233445566778899),(c['comparand'],0x0123456789abcdef)]:w(a,v);w(a+4,v>>32)
        ecx=c['target'];edx=c['desired'];args=[0x260000,c['comparand']]
    elif kind=='add':w(0x200000,0x89abcdef);w(0x200004,0x01234567);args=[0x260000,1,1,c['target']]
    else:w(0x200000,0x7fffffff if kind=='inc'else 1);ecx=c['target']
    esp=0x9f000
    for v in args:esp-=4;w(esp,v)
    esp-=4;w(esp,0x30000)
    values=[0x2468ace0,ecx,edx,0x11223344,esp,0x77889900,0x33445566,0x55667788]
    for r,v in zip(REGS,values):u.reg_write(r,v)
    u.reg_write(UC_X86_REG_EFLAGS,0x202);initial_words=list(struct.unpack('<2I',bytes(u.mem_read(0x200000,8))));u.emu_start(at,0x30000,count=100)
    assert u.reg_read(UC_X86_REG_EIP)==0x30000
    return dict(initial_page_words=initial_words,GPR=[u.reg_read(r)for r in REGS],EFLAGS=u.reg_read(UC_X86_REG_EFLAGS),
        physical_page_words=list(struct.unpack('<2I',bytes(u.mem_read(0x200000,8)))),
        list_words=[struct.unpack('<I',bytes(u.mem_read(a,4)))[0]for a in[c['head'],c['head']+4,c['node']]]if kind in['pop','push']else None)

def main():
    name=sys.argv[1];plan=read(OUT/'native-fault-ROM-plan.json');path=OUT/name/'reports/rom/result.json';r=read(path)
    rows=[];problems=[];previous_words=None
    for c,raw in zip(plan['cases'],r['rows']):
        n=c['id'];expected=oracle(c,previous_words);previous_words=expected['physical_page_words'];complete=raw[30]==0x55f00000+n
        checks=dict(completed=complete,one_fault=raw[0]==1,frontier_PC=raw[1]==c['fault_PC'],fault_CR2=raw[3]==0x200000)
        expected_if=1 if c['kind']in['inc','dec']or c['name']in['Compare64-desired-read','Compare64-comparand-read']else 0
        checks['initial_missing_page']=raw[13:15]==expected['initial_page_words']
        checks['fault_IF']=((raw[4]>>9)&1)==expected_if
        if c['access']!='RMW':checks['plain_access_error']=raw[2]==(2 if c['access']=='write'else 0)
        checks['normal_GPR']=raw[16:24]==expected['GPR']
        # AF is undefined after the Exfi AND; compare only architecturally defined fields.
        mask=0xec5 if c['kind']in['inc','dec']else 0xed5
        checks['normal_defined_FLAGS']=(raw[24]&mask)==(expected['EFLAGS']&mask)
        checks['normal_physical_page']=raw[25:27]==expected['physical_page_words']
        if expected['list_words']is not None:checks['normal_list']=raw[27:30]==expected['list_words']
        failed=[k for k,v in checks.items()if not v]
        if failed:problems.append(dict(case=c['name'],failed=failed))
        rows.append(dict(case=c['name'],raw_record=raw,checks=checks,normal_oracle=expected,
            fault_error_code=raw[2],fault_EFLAGS=hex(raw[4]),fault_ESP=hex(raw[9]),
            RMW_error_class_observed_not_assumed=c['access']=='RMW'))
    emit(name+'-fault-analysis-r2.json',dict(time_UTC=utcnow(),source_result_sha256=sha(path),plan_sha256=sha(OUT/'native-fault-ROM-plan.json'),
        completed=r['marker']=='0x55f0d00d',records_completed=r['records_completed'],CPU=r['effective_cpu_model'],
        all_local_frontiers_and_normal_endpoints_match=not problems,problems=problems,cases=rows,
        interpretation='Raw CPU-model missing-PTE exception and retry in owned synthetic buffers, outside original resident-memory API domain',
        not_a_physical_386_certificate=True,not_API_fault_rollback_or_pageable_memory_admission=True,
        NMI_DMA_MP_debug_and_all_fault_edges_not_covered=True,candidate_admitted=False))
    print('Fault frontier observations:',r['records_completed'],'completed;',len(problems),'cases with discrepancies; all raw contexts retained')

if __name__=='__main__':main()
