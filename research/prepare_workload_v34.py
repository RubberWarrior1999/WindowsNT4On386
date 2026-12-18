"""Fresh offline experimental VM and uniquely identified blank secondary disk."""
from superopt_v34 import *
from inspect_installed_boot import FAT16
from static_386_pe import Image
import shutil,struct,math
RUNTIME=DEST/'workload-runtime';VM=RUNTIME/'vm';LAB=DEST/'workload-lab'

def put_guest(path,guest,data):
    assert path.resolve()==(VM/'disk-cas-lab.img').resolve(),'Only this offline experimental copy may be edited'
    fs=FAT16(path);fat=bytearray(fs.fat);cap=fs.spc*fs.bps;bpb=fs.read(fs.base,512);sectors=struct.unpack_from('<H',bpb,19)[0] or struct.unpack_from('<I',bpb,32)[0];maximum=(fs.base+sectors*512-fs.dataat)//cap+1
    free=[n for n in range(2,min(maximum+1,len(fat)//2)) if struct.unpack_from('<H',fat,n*2)[0]==0];changes=[]
    def alloc(count):
        assert len(free)>=count;result=free[:count];del free[:count]
        for a,b in zip(result,result[1:]+[0xffff]):struct.pack_into('<H',fat,a*2,b)
        return result
    if guest in fs.files:
        entry=fs.files[guest];chain=fs.clusters(entry['cluster']);entry_at=entry['dir_offset'];e=bytearray(fs.read(entry_at,32))
    else:
        parent,filename=guest.rsplit('/',1);directory=fs.read(fs.rootat,fs.entries*32);clusters=None
        for component in parent.strip('/').split('/'):
            match=None
            for off in range(0,len(directory),32):
                q=directory[off:off+32]
                if q[0] in [0,0xe5] or q[11]==15 or not q[11]&16:continue
                name=q[:8].decode('ascii').rstrip()
                if name.upper()==component.upper():match=struct.unpack_from('<H',q,26)[0];break
            assert match is not None,(parent,component);clusters=fs.clusters(match);directory=fs.chain(match)
        off=next((off for off in range(0,len(directory),32) if directory[off] in [0,0xe5]),None)
        if off is None:
            extra=alloc(1)[0];struct.pack_into('<H',fat,clusters[-1]*2,extra);clusters.append(extra);off=len(directory);changes.append((fs.dataat+(extra-2)*cap,bytes(cap)))
        entry_at=fs.dataat+(clusters[off//cap]-2)*cap+off%cap;name,ext=filename.split('.');assert len(name)<=8 and len(ext)<=3
        e=bytearray(32);e[:11]=(name.ljust(8)+ext.ljust(3)).encode('ascii');e[11]=0x20;chain=[]
    need=math.ceil(len(data)/cap)
    if need>len(chain):
        extra=alloc(need-len(chain))
        if chain:struct.pack_into('<H',fat,chain[-1]*2,extra[0])
        chain+=extra
    struct.pack_into('<H',e,26,chain[0]);struct.pack_into('<I',e,28,len(data));changes.append((entry_at,bytes(e)))
    padded=data.ljust(len(chain)*cap,b'\0');changes.extend((fs.dataat+(c-2)*cap,padded[n*cap:(n+1)*cap]) for n,c in enumerate(chain))
    for n in range(fs.nf):changes.append((fs.base+(fs.res+n*fs.spf)*512,bytes(fat)))
    fs.close()
    with path.open('r+b') as f:
        for at,b in changes:f.seek(at);f.write(b)
    check=FAT16(path);assert check.content(guest)==data;check.close()

def boot_start_ntfs(data):
    hive=bytearray(data);assert hive[:4]==b'regf';u32=lambda at:struct.unpack_from('<I',hive,at)[0];u16=lambda at:struct.unpack_from('<H',hive,at)[0]
    if u32(4)!=u32(8):return data,dict(changed=False,reason='Dirty hive preserved; no invented recovery transaction')
    def cell(offset):return 0x1000+offset+4
    def keyname(offset):
        at=cell(offset);assert hive[at:at+2]==b'nk';n=u16(at+0x48);return bytes(hive[at+0x4c:at+0x4c+n]).decode('latin1' if u16(at+2)&0x20 else 'utf-16-le')
    def children(offset):
        at=cell(offset);tag=bytes(hive[at:at+2]);n=u16(at+2)
        if tag in [b'lf',b'lh']:return [u32(at+4+8*i) for i in range(n)]
        if tag==b'li':return [u32(at+4+4*i) for i in range(n)]
        if tag==b'ri':return [v for i in range(n) for v in children(u32(at+4+4*i))]
        raise ValueError(tag)
    root=u32(0x24);at=root
    for name in ['ControlSet001','Services','Ntfs']:
        base=cell(at);assert u32(base+0x14);at=next(x for x in children(u32(base+0x1c)) if keyname(x).lower()==name.lower())
    base=cell(at);values=cell(u32(base+0x28));record=None
    for n in range(u32(base+0x24)):
        v=cell(u32(values+4*n));assert hive[v:v+2]==b'vk';length=u16(v+2);name=bytes(hive[v+0x14:v+0x14+length]).decode('latin1' if u16(v+0x10)&1 else 'utf-16-le')
        if name.lower()=='start':record=v;break
    assert record and u32(record+0xc)==4 and (u32(record+4)&0x7fffffff)==4
    location=record+8 if u32(record+4)&0x80000000 else cell(u32(record+8));old=u32(location);struct.pack_into('<I',hive,location,0)
    return bytes(hive),dict(changed=old!=0,old=old,new=0,offset=location,sequence_unchanged=True,clean_offline_hive=True)

def main():
    assert not VM.exists();VM.mkdir(parents=True);source=ROOT/'vm/arith-v23-maxperf30-r2-386';before=core.sha((source/'disk-cas-lab.img').read_bytes())
    for name in ['disk-cas-lab.img','boot-cd-classic.img','86box.cfg']:shutil.copy2(source/name,VM/name)
    shutil.copytree(source/'nvr',VM/'nvr');fs=FAT16(VM/'disk-cas-lab.img');original=fs.content('/WINNT/SYSTEM32/WINLOGON.EXE');system=fs.content('/WINNT/SYSTEM32/CONFIG/SYSTEM');fs.close()
    hive,change=boot_start_ntfs(system)
    if change['changed']:put_guest(VM/'disk-cas-lab.img','/WINNT/SYSTEM32/CONFIG/SYSTEM',hive)
    put_guest(VM/'disk-cas-lab.img','/WINNT/SYSTEM32/NT4PERF.DLL',(LAB/'NT4PERF.DLL').read_bytes())
    ntfs=ROOT/'maxperf-v30/revision2/profile386/full/ntfs.sys';put_guest(VM/'disk-cas-lab.img','/WINNT/SYSTEM32/DRIVERS/NTFS.SYS',ntfs.read_bytes())
    im=Image(original,nonpaged=False);p=im.pe;entry0=p.OPTIONAL_HEADER.AddressOfEntryPoint;imports={s.name.decode():s.address-im.base for d in p.DIRECTORY_ENTRY_IMPORT for s in d.imports if s.name}
    name=im.alloc(b'NT4PERF.DLL\0',1);state=im.reserve(16);entry=im.reserve(0,16)
    code=f'''pushfd;pushad;call entrybase;entrybase:pop ebx;sub ebx,entrybase;lea eax,[ebx+{name}];push eax;call dword ptr [ebx+{imports['LoadLibraryA']}];mov [ebx+{state}],eax;popad;popfd;jmp {entry0};'''
    assert im.alloc(core.assemble(code,entry),1)==entry;struct.pack_into('<I',im.data,p.OPTIONAL_HEADER.get_field_absolute_offset('AddressOfEntryPoint'),entry);logon=im.finish();put_guest(VM/'disk-cas-lab.img','/WINNT/SYSTEM32/WINLOGON.EXE',logon)
    secondary=VM/'ntfs-secondary.img';sectors=256*16*63;mbr=bytearray(512);struct.pack_into('<I',mbr,440,0x3434544e);mbr[446:462]=bytes([0,1,1,0,7,15,63,255])+struct.pack('<II',63,sectors-63);mbr[510:]=b'\x55\xaa'
    with secondary.open('xb') as f:f.truncate(sectors*512);f.seek(0);f.write(mbr)
    cfg=(VM/'86box.cfg').read_text();cfg=cfg.replace('[Floppy and CD-ROM drives]','hdd_03_fn = ntfs-secondary.img\nhdd_03_ide_channel = 1:0\nhdd_03_parameters = 63, 16, 256, 0, ide\nhdd_03_speed = ramdisk\n\n[Floppy and CD-ROM drives]').replace('cdrom_01_ide_channel = 1:0','cdrom_01_ide_channel = 1:1');(VM/'86box.cfg').write_text(cfg)
    assert before==core.sha((source/'disk-cas-lab.img').read_bytes())
    meta=dict(source_disk_sha256=before,clone=str(VM),secondary=str(secondary),secondary_bytes=sectors*512,unique_secondary_signature='3434544e',ntfs_boot_service=change,WINLOGON_original_sha256=core.sha(original),WINLOGON_test_sha256=core.sha(logon),hook_state_rva=state,DLL_sha256=core.sha((LAB/'NT4PERF.DLL').read_bytes()),NTFS_payload_sha256=core.sha(ntfs.read_bytes()),previous_media_unchanged=True)
    (DEST/'workload-prepared.json').write_text(json.dumps(meta,indent=2)+'\n');print('Offline experimental clone, guarded secondary and NT4 diagnostic prepared',flush=True)
if __name__=='__main__':main()
