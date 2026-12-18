"""Independent FAT16/DOS bootstrap using only files from the supplied ISO."""
from v45_common import *
import shutil,subprocess,re

def floppy_files(image):
    bps=struct.unpack_from('<H',image,11)[0];spc=image[13];reserved=struct.unpack_from('<H',image,14)[0];nf=image[16];roots=struct.unpack_from('<H',image,17)[0];fs=struct.unpack_from('<H',image,22)[0];fat=image[reserved*bps:(reserved+fs)*bps];root=(reserved+nf*fs)*bps;data=root+((roots*32+bps-1)//bps)*bps;out={}
    for at in range(root,root+roots*32,32):
        row=image[at:at+32]
        if not row[0]:break
        if row[0]==0xe5 or row[11]&0x18 or row[11]==15:continue
        name=row[:8].decode().rstrip()+('.'+row[8:11].decode().rstrip()if row[8:11].strip()else '');size=struct.unpack_from('<I',row,28)[0];cluster=struct.unpack_from('<H',row,26)[0];blob=bytearray();seen=set()
        while 2<=cluster<0xff8 and len(blob)<size:
            assert cluster not in seen;seen.add(cluster);blob+=image[data+(cluster-2)*spc*bps:data+(cluster-1)*spc*bps];word=int.from_bytes(fat[cluster*3//2:cluster*3//2+2],'little');cluster=(word>>4)if cluster&1 else word&0xfff
        out[name]=bytes(blob[:size]);assert len(out[name])==size
    return out

def main():
    folder=OUT/'win95/vm';assert not folder.exists();folder.mkdir(parents=True)
    seed=REF/'windows/am386-dx40-performance-v44-B10/vm'
    for name in ['roms','nvr']:
        if (seed/name).exists():shutil.copytree(seed/name,folder/name)
    files=floppy_files((OUT/'win95/BOOT-ORIGINAL.img').read_bytes());license=(OUT/'win95/private/MSBATCH.INF').read_bytes();boot=bytearray((OUT/'win95/BOOT-ORIGINAL.img').read_bytes()[:512])
    auto=b'@ECHO OFF\r\nPATH C:\\;D:\\WIN95\r\nC:\\MSCDEX.EXE /D:MSCD001 /L:D > C:\\CDBOOT.LOG\r\nIF EXIST C:\\WINDOWS\\WIN.COM GOTO WINDOWS\r\nD:\\WIN95\\SETUP.EXE C:\\MSBATCH.INF /IS /IQ /IM /IE /IW\r\nGOTO END\r\n:WINDOWS\r\nC:\\WINDOWS\\WIN.COM\r\n:END\r\n'
    config=b'DEVICE=C:\\HIMEM.SYS\r\nDOS=HIGH,UMB\r\nDEVICE=C:\\CD1.SYS /D:MSCD001\r\nFILES=60\r\nBUFFERS=20\r\n'
    selected={n:files[n]for n in ['IO.SYS','MSDOS.SYS','COMMAND.COM','HIMEM.SYS','MSCDEX.EXE','CD1.SYS']};selected.update({'AUTOEXEC.BAT':auto,'CONFIG.SYS':config,'MSBATCH.INF':license,'N44CMP.EXE':(REF/'comparison-common-r1/N44CMP.EXE').read_bytes()})
    start=63;sectors=1024*16*63;length=sectors-start;fatsec=252;spc=16;rootsec=32;assert (length-1-fatsec*2-rootsec)//spc+2<=fatsec*256
    struct.pack_into('<HBHBHHBHHHII',boot,11,512,spc,1,2,512,0,0xf8,fatsec,63,16,start,length);boot[36]=0x80;boot[38]=0x29;struct.pack_into('<I',boot,39,0x45009502);boot[43:54]=b'W95V45LAB  ';boot[54:62]=b'FAT16   ';assert boot[510:]==b'\x55\xaa'
    with (seed/'disk-cas-lab.img').open('rb')as f:mbr=bytearray(f.read(512))
    mbr[446:510]=bytes(64);mbr[446:462]=struct.pack('<B3sB3sII',0x80,bytes([1,1,0]),6,bytes([15,255,255]),start,length);struct.pack_into('<I',mbr,440,0x45009502)
    fat=bytearray(fatsec*512);struct.pack_into('<HH',fat,0,0xfff8,0xffff);root=bytearray(rootsec*512);cluster=2;datastart=(start+1+fatsec*2+rootsec)*512
    disk=folder/'windows95.img'
    with disk.open('xb')as f:
        f.truncate(sectors*512);f.seek(0);f.write(mbr);f.seek(start*512);f.write(boot)
        for index,(name,blob)in enumerate(selected.items()):
            a,b=(name.split('.')+[''])[:2];at=index*32;root[at:at+11]=(a.ljust(8)+b.ljust(3)).encode();root[at+11]=0x27 if name in ['IO.SYS','MSDOS.SYS']else 0x20;struct.pack_into('<H',root,at+26,cluster);struct.pack_into('<I',root,at+28,len(blob));n=(len(blob)+spc*512-1)//(spc*512)
            f.seek(datastart+(cluster-2)*spc*512);f.write(blob)
            for q in range(n):struct.pack_into('<H',fat,(cluster+q)*2,0xffff if q==n-1 else cluster+q+1)
            cluster+=n
        for n in range(2):f.seek((start+1+n*fatsec)*512);f.write(fat)
        f.seek((start+1+fatsec*2)*512);f.write(root)
    cfg=(seed/'86box.cfg').read_text(encoding='utf-8-sig');a=cfg.index('[Hard disks]');b=cfg.index('[Floppy and CD-ROM drives]');cfg=cfg[:a]+'[Hard disks]\nhdd_01_fn = windows95.img\nhdd_01_ide_channel = 0:0\nhdd_01_parameters = 63, 16, 1024, 0, ide\nhdd_01_speed = ramdisk\n\n'+cfg[b:];cfg=cfg.replace('[Floppy and CD-ROM drives]','[Floppy and CD-ROM drives]\ncdrom_01_image_path = '+str(ROOT.parent/'Win95 OSR2.ISO'));put(folder/'86box.cfg',cfg.encode())
    # Standard AT user-defined drive geometry, only when the existing CMOS
    # layout/checksum is positively recognized. Otherwise retain UNKNOWN.
    changes=[]
    for path in (folder/'nvr').glob('*.nvr'):
        raw=bytearray(path.read_bytes())
        if len(raw)<128:continue
        expected=sum(raw[0x10:0x2e])&0xffff;stored=int.from_bytes(raw[0x2e:0x30],'big')
        if expected!=stored:changes.append(dict(file=path.name,status='CHECKSUM_LAYOUT_UNKNOWN'));continue
        before=bytes(raw);raw[0x12]=0xf0;raw[0x19]=47;raw[0x1a]=0;struct.pack_into('<H',raw,0x1b,1024);raw[0x1d]=16;struct.pack_into('<H',raw,0x1e,0xffff);raw[0x20]=8;struct.pack_into('<H',raw,0x21,1023);raw[0x23]=63;raw[0x2e:0x30]=(sum(raw[0x10:0x2e])&65535).to_bytes(2,'big');path.write_bytes(raw);changes.append(dict(file=path.name,status='PRIVATE_AT_GEOMETRY_UPDATED',before_sha256=hashlib.sha256(before).hexdigest(),after_sha256=sha(path)))
    result=subprocess.run(['compact.exe','/C','/I','/Q',str(disk)],capture_output=True);put(OUT/'win95/compression.log',result.stdout+result.stderr)
    emit('win95/VM-prepared.json',dict(VM=str(folder),disk_sha256=sha(disk),CPU_requested='Am386 DX-40',RAM_MB=32,FPU='387',disk_geometry=[63,16,1024],filesystem='FAT16',ISO_source_modified=False,license_user_supplied=True,license_not_in_report=True,CMOS=changes,boot_files={n:hashlib.sha256(v).hexdigest()for n,v in selected.items()if n!='MSBATCH.INF'},ramdisk_speed_is_not_physical_IO=True,installed=False))
    print('Independent Windows 95 FAT16 VM prepared; license value not printed',flush=True)

if __name__=='__main__':main()
