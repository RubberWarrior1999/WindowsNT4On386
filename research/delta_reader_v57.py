"""Read-only FAT view over a verified compact delta; no WORK or disk copy."""
from v57_common import *
from inspect_installed_boot import FAT16
import zipfile

class DeltaDisk:
    def __init__(self,checkpoint,disk):
        self.checkpoint=Path(checkpoint);record=read(self.checkpoint);assert record['passed']
        archive=ROOT/record['archive'];assert sha(archive)==record['archive_sha256'];self.archive=zipfile.ZipFile(archive)
        assert self.archive.testzip()is None;manifest=json.loads(self.archive.read('manifest.json'));assert manifest==record['manifest']
        self.row=next(d for d in manifest['disks']if d['name']==disk);self.length=self.row['length'];self.block=manifest['block_bytes']
        base=(ROOT/manifest['base']/disk).resolve();assert base.parent==(ROOT/'performance-v50/directdraw-s3-386-r1/vm').resolve()
        self.base=base.open('rb');self.changes={};old=hashlib.sha256();new=hashlib.sha256();offset=0
        changes={r['offset']:r for r in self.row['changes']}
        while data:=self.base.read(self.block):
            old.update(data)
            if offset in changes:
                r=changes[offset];data=self.archive.read(r['key']);assert len(data)==r['length']and hashlib.sha256(data).hexdigest()==r['sha256'];self.changes[offset]=data
            new.update(data);offset+=len(data)
        assert offset==self.length and old.hexdigest()==self.row['base_sha256']and new.hexdigest()==self.row['sha256']
    def read(self,at,n):
        assert 0<=at<=at+n<=self.length;parts=[]
        while n:
            block=(at//self.block)*self.block;offset=at-block;take=min(n,self.block-offset)
            if block in self.changes:data=self.changes[block][offset:offset+take]
            else:self.base.seek(at);data=self.base.read(take)
            assert len(data)==take;parts.append(data);at+=take;n-=take
        return b''.join(parts)
    def close(self):self.base.close();self.archive.close()

class DeltaFAT16(FAT16):
    def __init__(self,disk):
        self.disk=disk;m=self.read(0,512);self.base=struct.unpack_from('<I',m,454)[0]*512;b=self.read(self.base,512)
        self.bps=struct.unpack_from('<H',b,11)[0];self.spc=b[13];self.res=struct.unpack_from('<H',b,14)[0];self.nf=b[16];self.entries=struct.unpack_from('<H',b,17)[0];self.spf=struct.unpack_from('<H',b,22)[0]
        assert self.bps==512 and self.spc and self.spf
        self.fat=self.read(self.base+self.res*self.bps,self.spf*self.bps);self.rootat=self.base+(self.res+self.nf*self.spf)*self.bps;self.dataat=self.rootat+((self.entries*32+self.bps-1)//self.bps)*self.bps
        self.files={};self.walk(self.read(self.rootat,self.entries*32),self.rootat)
    def read(self,at,n):return self.disk.read(at,n)
    def close(self):self.disk.close()

