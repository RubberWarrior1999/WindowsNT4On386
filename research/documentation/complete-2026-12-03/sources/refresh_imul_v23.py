"""Regenerate real-site alternatives after synthesizer refinement; no PE edits."""
from imul_synthesis_v23 import *


def main():
    path=EX/(sys.argv[1] if len(sys.argv)>1 else 'inventory.json');inventory=json.loads(path.read_text());rows=0;changed=0
    for m in inventory['modules']:
        for r in m['multiplications']:
            n=r['constant']
            if n is None or r['double_width']:continue
            old=cycles(n);encoded=(r.get('constant_origin') or {}).get('encoded_bits')
            if n<0:old=[9,14 if encoded==8 else 22 if r['width']==16 else 38]
            if (r.get('constant_origin') or {}).get('kind')=='loaded_register':
                src=r['asm'].split(',')[-1].strip()
                if src!=r['constant_origin']['register']:old=[9,22 if r['width']==16 else 38]
            # Both source/destination width and address overrides are charged.
            raw=bytes.fromhex(r['bytes']);prefix=0
            for b in raw:
                if b in [0x66,0x67]:prefix+=2
                elif b in [0x26,0x2e,0x36,0x3e,0x64,0x65]:continue
                else:break
            old=[x+prefix+(3 if r['memory_operand'] else 0) for x in old];r['old_cycles_386']=old
            if not r['variable_register']:continue
            before={x['bytes'] for x in r.get('exact_size_options',[])}
            a=alternatives(n,r['destination'],r['variable_register'],r['width']);size=len(raw)
            r['alternatives']=a[:16];r['exact_size_options']=[x for x in a if x['size']==size and x['cycles']<old[0]][:8]
            after={x['bytes'] for x in r['exact_size_options']};changed+=before!=after;rows+=1
            if rows%2000==0:print('Refreshed',rows,'register sites',flush=True)
    inventory['synthesis_revision']=2;inventory['cycle_model']='Intel 80386 core timing and early-out formula for known positive optimizing multiplier; negative/unknown optimizing operand conservatively ranged. Size-override prefixes charged two cycles each as in 86Box; no wait-state/prefetch speedup guarantee.'
    path.write_text(json.dumps(inventory,indent=2)+'\n');print('Refreshed',rows,'register multiply sites;',changed,'exact-size option sets changed',flush=True)


if __name__=='__main__':main()
