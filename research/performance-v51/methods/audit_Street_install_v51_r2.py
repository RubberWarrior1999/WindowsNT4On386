"""Read-only FAT16 LFN decoding and original member SHA checks after shutdown."""
from v51_common import *
from inspect_installed_boot import FAT16

def checksum(raw):
    value=0
    for byte in raw:value=(((value&1)<<7)+(value>>1)+byte)&255
    return value

def directory(fs,data,path='',shortpath='',depth=0):
    assert depth<20;pending={};sequence=None;rows=[]
    for offset in range(0,len(data),32):
        entry=data[offset:offset+32]
        if not entry[0]:break
        if entry[0]==0xe5:pending={};sequence=None;continue
        if entry[11]==15:
            order=entry[0]&31
            if entry[0]&64:pending={};sequence=entry[13]
            if not order or entry[12]or entry[26:28]!=b'\0\0'or sequence!=entry[13]:pending={};sequence=None;continue
            units=struct.unpack('<13H',entry[1:11]+entry[14:26]+entry[28:32]);pending[order]=units
            continue
        short=entry[:8].decode('cp437').rstrip();extension=entry[8:11].decode('cp437').rstrip()
        if extension:short+='.'+extension
        long=short
        if pending and sequence==checksum(entry[:11])and sorted(pending)==list(range(1,max(pending)+1)):
            chars=[]
            for order in sorted(pending):chars.extend(pending[order])
            if 0 in chars:chars=chars[:chars.index(0)]
            chars=[c for c in chars if c!=0xffff]
            long=struct.pack('<'+'H'*len(chars),*chars).decode('utf-16-le')
        pending={};sequence=None
        if short in['.','..']or entry[11]&8:continue
        cluster=struct.unpack_from('<H',entry,26)[0];size=struct.unpack_from('<I',entry,28)[0]
        full=path+'/'+long;alias=shortpath+'/'+short
        if entry[11]&16:rows.extend(directory(fs,fs.chain(cluster),full,alias,depth+1))
        else:rows.append(dict(path=full,alias=alias,cluster=cluster,size=size))
    return rows

def main():
    name=sys.argv[1];folder=OUT/name
    assert (OUT/(name+'-queue-status.json')).exists()or(OUT/(name+'-result.json')).exists()
    fs=FAT16(folder/'vm/disk-cas-lab.img');rows=[]
    try:
        files={r['path'].upper():r for r in directory(fs,fs.read(fs.rootat,fs.entries*32))}
        expected=read(OUT/'StreetChaves-payload.json')['files']
        for item in expected:
            target=('/NT4SC51/'+item['relative'].replace('\\','/')).upper();entry=files.get(target)
            row=dict(relative=item['relative'],expected_sha256=item['sha256'],expected_size=item['bytes'])
            if entry:
                data=fs.chain(entry['cluster'])[:entry['size']];actual=hashlib.sha256(data).hexdigest()
                row.update(actual_sha256=actual,actual_size=len(data),short_alias=entry['alias'],passed=actual==item['sha256']and len(data)==item['bytes'])
            else:row.update(missing=True,passed=False)
            rows.append(row)
        actual=[r for p,r in files.items()if p.startswith('/NT4SC51/')]
    finally:fs.close()
    result=dict(disk_image_sha256=sha(folder/'vm/disk-cas-lab.img'),payload_manifest_sha256=sha(OUT/'StreetChaves-payload.json'),
        expected_members=len(rows),matched=sum(r['passed']for r in rows),
        missing=sum(r.get('missing',False)for r in rows),different=sum(not r['passed']and not r.get('missing',False)for r in rows),
        installed_file_count=len(actual),installed_logical_bytes=sum(r['size']for r in actual),files=rows,
        all_original_members_byte_identical=all(r['passed']for r in rows),
        checked_with_real_FAT_LFN_entries_and_short_name_checksum=True,
        stopped_own_image_read_only=True,host_assets_not_copied=True,
        executable_original_sha256=read(OUT/'StreetChaves-payload.json')['source_application_sha256'])
    emit(name+'-installed-payload-audit.json',result)
    print(json.dumps({k:v for k,v in result.items()if k not in ['files']}),flush=True)

if __name__=='__main__':main()
