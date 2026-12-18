"""Small generated ISO fixtures; contains no Windows material."""
from pathlib import Path
import json,struct,zipfile,zlib
from .engine import BLOCK,sha,digest,inspect_iso

def image():
    data=bytearray(2**20)
    for sector,kind in [(16,1),(17,0),(18,255)]:
        at=sector*2048;data[at]=kind;data[at+1:at+7]=b'CD001\x01'
    p=16*2048;data[p+40:p+72]=b'SYNTHETIC'.ljust(32,b' ')
    data[p+80:p+88]=struct.pack('<I',len(data)//2048)+struct.pack('>I',len(data)//2048);data[p+128:p+132]=b'\x00\x08\x08\x00'
    at=17*2048;data[at+7:at+30]=b'EL TORITO SPECIFICATION';struct.pack_into('<I',data,at+71,20)
    cat=20*2048;data[cat]=1;data[cat+30:cat+32]=b'\x55\xaa'
    words=struct.unpack('<16H',data[cat:cat+32]);struct.pack_into('<H',data,cat+28,(-sum(words))&65535)
    data[cat+32]=0x88;struct.pack_into('<H',data,cat+34,0x7c0);struct.pack_into('<H',data,cat+38,4);struct.pack_into('<I',data,cat+40,21)
    data[21*2048:22*2048]=bytes(range(256))*8
    return bytes(data)

def fixture(root,mutate=None):
    source=root/'original.iso';target=root/'reference.iso';package=root/'patch.nt4patch'
    raw=image();new=bytearray(raw);new[100000:100017]=b'NT4-PRIVATE-TEST!'
    source.write_bytes(raw);target.write_bytes(new)
    s=dict(bytes=len(raw),sha256=sha(raw));t=dict(bytes=len(new),sha256=sha(new));rows=[];packed=bytearray()
    for at in range(0,len(new),BLOCK):
        a=raw[at:at+BLOCK];b=new[at:at+BLOCK]
        if a==b:continue
        xor=bytes(x^y for x,y in zip(a,b));comp=zlib.compress(xor)
        rows.append(dict(offset=at,bytes=len(b),packed_offset=len(packed),packed_bytes=len(comp),xor_sha256=sha(xor)));packed.extend(comp)
    m=dict(format='nt4on386-iso-xor-v1',block_bytes=BLOCK,source=s,target=t,blocks=rows)
    if mutate:mutate(m,packed)
    with zipfile.ZipFile(package,'x')as z:z.writestr('manifest.json',json.dumps(m));z.writestr('delta.bin',packed)
    p=dict(id='synthetic',source=s,target=t,package=dict(bytes=package.stat().st_size,sha256=digest(package)),source_iso=inspect_iso(source),target_iso=inspect_iso(target))
    return source,target,package,p

