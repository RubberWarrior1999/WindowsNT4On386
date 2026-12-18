"""Read-only ISO identity and boot metadata. No execution or host mounting."""
from v45_common import *

def entries(handle,lba,size,prefix=''):
    handle.seek(lba*2048);data=handle.read(size);out=[];pos=0
    while pos<len(data):
        n=data[pos]
        if not n:pos=(pos//2048+1)*2048;continue
        row=data[pos:pos+n];assert len(row)>=34;name=row[33:33+row[32]].decode('ascii',errors='replace').split(';')[0];pos+=n
        if name in ['\0','\x01']:continue
        out.append(dict(path=prefix+'/'+name,LBA=struct.unpack_from('<I',row,2)[0],size=struct.unpack_from('<I',row,10)[0],directory=bool(row[25]&2)))
    return out

def main():
    file=ROOT.parent/'Win95 OSR2.ISO';assert file.is_file();records=[];boot=[];files=[]
    with file.open('rb')as f:
        for sector in range(16,64):
            f.seek(sector*2048);r=f.read(2048)
            if r[1:6]!=b'CD001':break
            records.append(dict(type=r[0],sector=sector))
            if r[0]==0:boot.append(dict(system=r[7:39].rstrip(b'\0 ').decode(errors='replace'),catalog_LBA=struct.unpack_from('<I',r,71)[0]))
            if r[0]==1:
                volume=r[40:72].decode('ascii').strip();root=r[156:190];pending=entries(f,struct.unpack_from('<I',root,2)[0],struct.unpack_from('<I',root,10)[0])
                while pending:
                    x=pending.pop();files.append(x)
                    if x['directory']:pending+=entries(f,x['LBA'],x['size'],x['path'])
            if r[0]==255:break
        samples=[]
        for x in files:
            if x['path'].upper().endswith(('SETUP.TXT','README.TXT','MSBATCH.INF','SETUPPP.INF','LAYOUT.INF'))and x['size']<200000:
                f.seek(x['LBA']*2048);raw=f.read(x['size']);put(OUT/'win95/metadata'/x['path'].lstrip('/'),raw);samples.append(dict(path=x['path'],sha256=hashlib.sha256(raw).hexdigest(),product_key_content_not_printed=True))
    emit('win95/ISO-inventory.json',dict(path=str(file),sha256=sha(file),size=file.stat().st_size,volume_id=volume,descriptors=records,boot_records=boot,files=files,metadata=samples,user_supplied_label='Windows 95 OSR2',edition_not_yet_certified_from_installed_system=True,source_modified=False,downloaded=False,reference_RTM=False))
    print('Windows 95 medium inventoried',volume,len(files),'entries; boot records',len(boot),flush=True)

if __name__=='__main__':main()
