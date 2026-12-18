"""Extract and inventory the user-supplied El Torito boot image read-only."""
from v45_common import *

def main():
    meta=read(OUT/'win95/ISO-inventory.json');file=Path(meta['path'])
    with file.open('rb')as f:
        f.seek(meta['boot_records'][0]['catalog_LBA']*2048);catalog=f.read(2048);assert catalog[30:32]==b'\x55\xaa'and sum(struct.unpack('<16H',catalog[:32]))&65535==0
        entry=catalog[32:64];lba=struct.unpack_from('<I',entry,8)[0];kind=entry[1]&15;size={1:1200*1024,2:1440*1024,3:2880*1024}.get(kind)
        assert entry[0]==0x88 and size,('boot media type',kind);f.seek(lba*2048);image=f.read(size);assert len(image)==size
    put(OUT/'win95/BOOT-ORIGINAL.img',image);bps=struct.unpack_from('<H',image,11)[0];reserved=struct.unpack_from('<H',image,14)[0];nf=image[16];rootentries=struct.unpack_from('<H',image,17)[0];fatsecs=struct.unpack_from('<H',image,22)[0];offset=(reserved+nf*fatsecs)*bps;files=[]
    for at in range(offset,offset+rootentries*32,32):
        r=image[at:at+32]
        if not r[0]:break
        if r[0]==0xe5 or r[11]&0x18 or r[11]==15:continue
        name=r[:8].decode('ascii').rstrip();ext=r[8:11].decode('ascii').rstrip();files.append(dict(name=name+('.'+ext if ext else ''),size=struct.unpack_from('<I',r,28)[0],cluster=struct.unpack_from('<H',r,26)[0]))
    emit('win95/boot-image.json',dict(bootable=True,media=kind,LBA=lba,size=size,sha256=hashlib.sha256(image).hexdigest(),root_files=files,ISO_modified=False,installation_started=False))
    print('El Torito boot image extracted',size,[(x['name'],x['size'])for x in files],flush=True)

if __name__=='__main__':main()
