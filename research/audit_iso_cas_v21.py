"""Read-only expanded CAS search: CD modules, direct/IAT/thunk/register calls.

Classification is a review queue, never permission to replace an instruction.
Keep only candidate PE files, not a second extraction of the installation CD.
"""
from pathlib import Path
import bisect, collections, ctypes, hashlib, io, json, sys
ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT/'tools/python'), str(ROOT.parent/'xp486-cpuid/tools/python')]
import pycdlib, pefile
from capstone import CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from audit_atomic_folds import decode, cas_loop
from make_fast_cas_iso import SOURCE_SHA, digest

OUT = ROOT/'reports/cas-expanded-v21'


def main():
    OUT.mkdir(exist_ok=True)
    (OUT/'candidates').mkdir(exist_ok=True)
    source = ROOT.parent/'Windows NT 4.0 - 386 kernel v12 experimental.iso'
    assert digest(source) == SOURCE_SHA
    fs = ctypes.WinDLL('setupapi').SetupDecompressOrCopyFileW
    fs.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_void_p]
    fs.restype = ctypes.c_uint
    old = json.loads((ROOT/'reports/cas-bit-v20/review.json').read_text())
    known = {(x['module'].rsplit('/', 1)[-1].lower(), int(x['rva'], 16)) for x in old['all_sites']}
    for path in (ROOT/'kernel-386-v15').glob('*.static.json'):
        m = json.loads(path.read_text())
        known.update((m['name'], x['rva']) for x in m['items'] if x['op'] == 'cmpxchg')
    oldcalls = json.loads((ROOT/'reports/cas-zero-v20/import-call-sites.json').read_text())
    knowncalls = {(x['module'].lower(), int(x['call_rva'], 16))
                  for x in oldcalls['sites'] if x['api'] == 'InterlockedCompareExchange'}
    cd = pycdlib.PyCdlib(); cd.open(str(source))
    paths = []
    for directory, _, files in cd.walk(iso_path='/'):
        if not (directory.startswith('/I386') or '/X86' in directory or '/I386/' in directory):
            continue
        for name in files:
            ext = name.split(';')[0].rsplit('.', 1)[-1]
            if ext in ['EXE','DLL','SYS','DRV','TSP','OCX','EX_','DL_','SY_','DR_','TS_','OC_']:
                paths.append(directory.rstrip('/')+'/'+name)
    hashes, raw_seen = {}, {}
    inventory, rows, calls, failures = [], [], [], []
    for number, path in enumerate(sorted(paths), 1):
        buf = io.BytesIO(); cd.get_file_from_iso_fp(buf, iso_path=path); packed = buf.getvalue()
        packed_sha = hashlib.sha256(packed).hexdigest()
        if packed_sha in raw_seen:
            raw_seen[packed_sha]['aliases'].append(path)
            continue
        data = packed
        if data[:4] in [b'MSCF', b'SZDD']:
            if data[:4] == b'MSCF' and int.from_bytes(data[28:30], 'little') != 1:
                failures.append(dict(path=path, reason='Multi-file archive requires separate expansion')); continue
            scratch = OUT/'scratch.cab'; expanded = OUT/'scratch.bin'; scratch.write_bytes(data)
            error = fs(str(scratch), str(expanded), None)
            if error:
                failures.append(dict(path=path, winerror=error)); continue
            data = expanded.read_bytes()
        if data[:2] != b'MZ':
            continue
        try:
            p = pefile.PE(data=data, fast_load=True)
            if p.FILE_HEADER.Machine != 0x14c:
                continue
            p.parse_data_directories([1])
        except pefile.PEFormatError:
            continue
        key = hashlib.sha256(data).hexdigest()
        if key in hashes:
            hashes[key]['aliases'].append(path); raw_seen[packed_sha] = hashes[key]; continue
        name = path.rsplit('/',1)[-1].lower()
        if name.endswith('_'):
            name = name[:-1] + {'ex_':'e','dl_':'l','sy_':'s','dr_':'v','ts_':'p','oc_':'x'}[name[-3:]]
        slots = {imp.address: imp.name.decode() for dep in getattr(p,'DIRECTORY_ENTRY_IMPORT',[])
                 for imp in dep.imports if imp.name == b'InterlockedCompareExchange'}
        hasop = any(b'\x0f\xb1' in s.get_data() or b'\x0f\xb0' in s.get_data()
                    for s in p.sections if s.Characteristics & 0x20000000)
        entry = dict(path=path, name=name, aliases=[], sha256=key,
                     raw_cas_prefilter=hasop, compareexchange_import=bool(slots))
        inventory.append(entry); hashes[key]=entry; raw_seen[packed_sha]=entry
        if not hasop and not slots:
            continue
        p = pefile.PE(data=data); d, protected, excluded = decode(p)
        addresses = sorted(d); indices = {a:n for n,a in enumerate(addresses)}
        def context(at, before=14, after=16):
            n=indices[at]
            return [dict(rva=hex(a), asm=d[a].mnemonic+' '+d[a].op_str, bytes=d[a].bytes.hex())
                    for a in addresses[max(0,n-before):n+after]]
        stubs = {}
        for at, instruction in d.items():
            if instruction.mnemonic == 'jmp' and instruction.operands and instruction.operands[0].type == X86_OP_MEM:
                mem = instruction.operands[0].mem
                if not mem.base and not mem.index and mem.disp & 0xffffffff in slots:
                    stubs[at] = slots[mem.disp & 0xffffffff]
        aliases = {}
        found = 0
        for at in addresses:
            i=d[at]; op=i.mnemonic.removeprefix('lock ')
            if op == 'cmpxchg':
                row = cas_loop(i,d,protected)
                row.update(module=name,path=path,sha256=key,rva=hex(at),instruction=i.mnemonic+' '+i.op_str,
                           already_reviewed_name_and_rva=(name,at) in known,context=context(at))
                # A delayed flag branch can hide a retry loop from the immediate-JNE scan.
                next_pc=at+i.size; skipped=[]
                while next_pc in d and len(skipped)<4 and d[next_pc].mnemonic in ['nop','mov','lea','push','pop']:
                    skipped.append(next_pc);next_pc+=d[next_pc].size
                branch=d.get(next_pc)
                if skipped and branch and branch.mnemonic == 'jne' and branch.operands[0].type == X86_OP_IMM and branch.operands[0].imm <= at:
                    shadow=dict(d);shadow[at+i.size]=branch
                    row['delayed_retry_review']=cas_loop(i,shadow,protected)
                    row['delayed_retry_preserve_side_effects']=[hex(x) for x in skipped]
                rows.append(row);found+=1
            if i.group(CS_GRP_CALL):
                api=None; origin=None; operand=i.operands[0]
                if operand.type == X86_OP_MEM and not operand.mem.base and not operand.mem.index:
                    api=slots.get(operand.mem.disp & 0xffffffff);origin='direct_IAT'
                elif operand.type == X86_OP_IMM:
                    api=stubs.get(operand.imm&0xffffffff);origin='import_thunk'
                elif operand.type == X86_OP_REG:
                    api=aliases.get(i.reg_name(operand.reg));origin='local_register_alias'
                if api:
                    calls.append(dict(module=name,path=path,sha256=key,rva=hex(at),api=api,origin=origin,
                        already_reviewed_name_and_rva=(name,at) in knowncalls,context=context(at,18,25)))
                aliases.clear()
            elif i.group(CS_GRP_JUMP) or i.group(CS_GRP_RET) or at in protected:
                aliases.clear()
            else:
                _, writes=i.regs_access()
                for reg in writes:
                    aliases.pop(i.reg_name(reg),None)
            if i.mnemonic == 'mov' and len(i.operands)==2 and i.operands[0].type==X86_OP_REG:
                dest=i.reg_name(i.operands[0].reg);right=i.operands[1]
                if right.type==X86_OP_MEM and not right.mem.base and not right.mem.index and right.mem.disp & 0xffffffff in slots:
                    aliases[dest]=slots[right.mem.disp & 0xffffffff]
        entry.update(decoded_cmpxchg=found,metadata_candidates_excluded=len(excluded))
        if found or slots:
            (OUT/'candidates'/(key+'-'+name)).write_bytes(data)
            print(path,'CAS',found,'import',bool(slots),flush=True)
        if number%100==0:
            print('Screened CD paths',number,'/',len(paths),'unique x86 PE',len(inventory),flush=True)
        report=dict(source_sha256=SOURCE_SHA,files_considered=len(paths),progress=number,
            unique_x86_pe=len(inventory),decoded_cmpxchg=len(rows),compareexchange_calls=len(calls),
            new_name_rva_sites=sum(not r['already_reviewed_name_and_rva'] for r in rows),
            new_name_rva_calls=sum(not r['already_reviewed_name_and_rva'] for r in calls),
            statuses=dict(collections.Counter(r['status'] for r in rows)),inventory=inventory,sites=rows,calls=calls,failures=failures,
            approved_replacements=[],limits='Static decoding can include embedded data. Name/RVA novelty is a triage label, not proof. Dynamic exports and aliases across basic blocks remain unproven. No binary changed by this search.')
        (OUT/'progress.json').write_text(json.dumps(report,indent=2)+'\n')
    cd.close()
    report.update(complete=True,progress=len(paths),unique_x86_pe=len(inventory),inventory=inventory)
    (OUT/'review.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k not in ['inventory','sites','calls','failures']},indent=2),flush=True)
    for scratch in [OUT/'scratch.bin',OUT/'scratch.cab']:
        if scratch.exists():scratch.unlink()


if __name__ == '__main__':
    main()
