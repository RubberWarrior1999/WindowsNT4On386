"""Count executed transfers, not just static JMP instructions, for actual stubs."""
from test_compact_graphics_v24 import *
from unicorn import UC_HOOK_CODE
from test_static_386_v14 import rebased,put

def main():
    report=json.loads((SECOND/'overlay.json').read_text());rows=[]
    for pair in report['pairs']:
        key=pair['module'];variant='mp' if key=='win32k.sys' else 'up';name='win32k.sys' if 'win32k' in key else key;values=[]
        for mode in ['baseline','compact','broad']:
            f=t.fixture(name,key,t.PROFILES[0],0,variant,report,True) if mode=='broad' else fixture(name,key,t.PROFILES[0],0,variant,report,mode=='compact')
            if mode=='compact' and 'win32k' in key:
                # Execute the actual VGA initializer after WIN32K's own entry,
                # as in the captured live NT4 module dependency order.
                vp=pefile.PE(str(DEST/'vga.dll'));vb=0xb3000000;f.map(vb,vp.OPTIONAL_HEADER.SizeOfImage);f.u.mem_write(vb,rebased(vp,vb));vm=json.loads(META['vga.dll'].read_text());via=vm['helpers']['via_win32k'];put(f.u,vb+via['anchor_iat_rva'],f.base+via['anchor_export_rva']);initialize(f,'vga.dll',vb)
            counts=collections.Counter();md=Cs(CS_ARCH_X86,CS_MODE_32)
            def hook(u,pc,size,data):
                if pc==f.stop_at:return
                i=next(md.disasm(bytes(u.mem_read(pc,size)),pc));counts['instructions']+=1
                if i.mnemonic=='jmp':counts['unconditional_jumps']+=1
                elif i.mnemonic=='call':counts['calls']+=1
                elif i.mnemonic.startswith('ret'):counts['returns']+=1
                elif i.mnemonic.startswith(('j','loop')):counts['conditional_transfer_instructions']+=1
            handle=f.u.hook_add(UC_HOOK_CODE,hook);t.pair_trial(f,pair,3);f.u.hook_del(handle);values.append(dict(counts))
        rows.append(dict(module=key,first_rva=pair['first_rva'],second_rva=pair['second_rva'],baseline=values[0],compact=values[1],broad=values[2],unconditional_jumps_avoided=values[0]['unconditional_jumps']-values[1]['unconditional_jumps'],broad_unconditional_jumps_avoided=values[0]['unconditional_jumps']-values[2]['unconditional_jumps']))
    result=dict(passed=True,pairs=rows,net_pair_unconditional_jumps_avoided=sum(r['unconditional_jumps_avoided'] for r in rows),broad_net_pair_unconditional_jumps_avoided=sum(r['broad_unconditional_jumps_avoided'] for r in rows),scope='One full source-to-continuation traversal per admitted 386 pair, after actual VGA initialization of WIN32K, including real generated CPU helpers. Each counted transfer executed. This is a trace count, not a measured frequency or a timing claim.',obsolete_trampolines_physically_deleted=0)
    # Includes jumps inside the old CPU/PIC helpers as well as the pair's own
    # structural detours. Do not equate the latter's static count with this sum.
    assert all(r['unconditional_jumps_avoided']>0 for r in rows)
    (DEST/'transfer-traces.json').write_text(json.dumps(result,indent=2)+'\n');print(result['net_pair_unconditional_jumps_avoided'],'net pair JMPs avoided',flush=True)

if __name__=='__main__':main()
