from v55_common import *
from build_guest_v55 import build
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    record=build(ROOT/'branch_routes_v55.c',OUT/'branch-route-lab-r1');emit('branch-route-build.json',record)
    prior=read(OUT/'active-route-targets-r2.json');targets=prior['targets'];image=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    for at,label in[(0x3e400,'Compare64-low-comparison'),(0x3e405,'Compare64-high-comparison'),
        (0x3e40a,'Compare64-success-first-store'),(0x3e416,'Compare64-mismatch-reload'),
        (0x3e444,'AddLarge-redundant-stack-reload'),(0x3e370,'SListPop-nonempty-next-read')]:
        assert not any(t['pc']==base+at for t in targets)
        i=next(md.disasm(image.get_data(at,15),at,count=1));targets.append(dict(id=len(targets)+1,module='ntoskrnl.exe',RVA=at,pc=base+at,
            bytes=i.bytes.hex(),labels=[label],kind='native selected branch or memory frontier',first_instruction=i.mnemonic+' '+i.op_str,static_presence_is_not_frequency=True))
    assert len(targets)<=256 and len({t['pc']for t in targets})==len(targets)
    put(OUT/'active-route-targets-r3.txt',''.join(f"{t['pc']:x} {len(bytes.fromhex(t['bytes']))} {t['id']} {t['bytes']}\n"for t in targets).encode())
    emit('active-route-targets-r3.json',dict(prior,revision=3,targets=targets,target_count=len(targets),
        previous_revision_sha256=sha(OUT/'active-route-targets-r2.json'),new_obligation='Actual original Compare64 branch outcomes and native data frontiers'))
    emit('branch-route-predeclared.json',dict(source_sha256=sha(ROOT/'branch_routes_v55.c'),target_sha256=sha(OUT/'active-route-targets-r3.json'),
        source_modules=prior['source_modules'],phases={'0':'boot and untagged intervals','9':'idle3000ms','10':'100 existing private-operand CAS calls then idle3000ms','99':'final flush'},
        original_Interlocked_implementations_unchanged=True,no_completed_process_heap_file_or_concurrency_campaign_repeated=True,
        obligations=['cache0/1/2/other/unreadable observed at actual detector entry','Compare64 low match/high match/store/mismatch counts','SListPop nonempty fraction','AddLarge redundant reload count'],
        not_a_new_API_timing_campaign=True,
        benefit_model='Use already measured component hot saving and cold overhead only with actual entry-cache state counts; still not admissible due debug negatives',
        branch_model='Do not emit or test a layout candidate until actual low/high/success frequency indicates potential positive benefit',
        shared_lock_and_previous_closed_r2_disk_delta_required=True))
    print('Predicate workload built:',len(targets),'unique probes; idle/CAS stimulus only; no system modification',flush=True)

if __name__=='__main__':main()
