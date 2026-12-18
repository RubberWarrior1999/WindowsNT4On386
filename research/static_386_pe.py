"""PE32 append-before-relocations support for the exact NT4 low-alignment images."""
import struct,collections
import pefile
def align(n,a):return (n+a-1)//a*a
def normalized_layout(data):
    """Materialize a high-alignment user image at unchanged runtime RVAs.

    FileAlignment becomes SectionAlignment, with original BSS materialized as
    zero bytes. This avoids shifting any code/data RVA while making append-
    before-relocations possible. Debug/file pointers and overlay are retained.
    """
    p=pefile.PE(data=data);a=p.OPTIONAL_HEADER.SectionAlignment
    assert 512<=a<=65536 and a&(a-1)==0
    last_end=max(s.PointerToRawData+s.SizeOfRawData for s in p.sections)
    overlay=data[last_end:];end=max(s.VirtualAddress+align(max(s.Misc_VirtualSize,s.SizeOfRawData),a) for s in p.sections)
    out=bytearray(end);out[:p.OPTIONAL_HEADER.SizeOfHeaders]=data[:p.OPTIONAL_HEADER.SizeOfHeaders]
    def file_offset(old):
        if old>=last_end:return end+old-last_end
        if old<p.OPTIONAL_HEADER.SizeOfHeaders:return old
        return p.get_rva_from_offset(old)
    code=data_count=0
    for index,s in enumerate(p.sections):
        size=align(max(s.Misc_VirtualSize,s.SizeOfRawData),a)
        if index+1<len(p.sections):assert s.VirtualAddress+size<=p.sections[index+1].VirtualAddress
        out[s.VirtualAddress:s.VirtualAddress+s.SizeOfRawData]=s.get_data()
        struct.pack_into('<I',out,s.get_field_absolute_offset('PointerToRawData'),s.VirtualAddress)
        struct.pack_into('<I',out,s.get_field_absolute_offset('SizeOfRawData'),size)
        if s.Characteristics&0x20:code+=size
        if s.Characteristics&0x40:data_count+=size
    for field,value in [('FileAlignment',a),('SizeOfHeaders',p.sections[0].VirtualAddress),('SizeOfImage',end),('SizeOfCode',code),('SizeOfInitializedData',data_count)]:
        struct.pack_into('<I',out,p.OPTIONAL_HEADER.get_field_absolute_offset(field),value)
    file_pointer_fields=set()
    for d in getattr(p,'DIRECTORY_ENTRY_DEBUG',[]):
        if d.struct.PointerToRawData:
            field=p.get_rva_from_offset(d.struct.get_field_absolute_offset('PointerToRawData'))
            file_pointer_fields.update(range(field,field+4))
            struct.pack_into('<I',out,field,file_offset(d.struct.PointerToRawData))
    if p.FILE_HEADER.PointerToSymbolTable:struct.pack_into('<I',out,p.FILE_HEADER.get_field_absolute_offset('PointerToSymbolTable'),file_offset(p.FILE_HEADER.PointerToSymbolTable))
    security=p.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    if security.VirtualAddress:struct.pack_into('<I',out,security.get_field_absolute_offset('VirtualAddress'),file_offset(security.VirtualAddress))
    out.extend(overlay)
    check=pefile.PE(data=out)
    for s in p.sections:
        before=s.get_data();after=check.get_data(s.VirtualAddress,s.SizeOfRawData)
        assert len(before)==len(after)
        assert all(a==b or s.VirtualAddress+i in file_pointer_fields for i,(a,b) in enumerate(zip(before,after)))
    return bytes(out)
class Image:
    def __init__(self,data,nonpaged=True,discard_empty_reloc_padding=False):
        self.discard_empty_reloc_padding=discard_empty_reloc_padding
        original_p=pefile.PE(data=data)
        needs=(original_p.OPTIONAL_HEADER.SectionAlignment!=original_p.OPTIONAL_HEADER.FileAlignment or any(s.VirtualAddress!=s.PointerToRawData for s in original_p.sections))
        if needs:
            assert not nonpaged,'Kernel images require their validated original low-alignment layout'
            data=normalized_layout(data)
        self.normalized_user_layout=needs
        self.original=data;self.pe=p=pefile.PE(data=data);self.nonpaged=nonpaged
        self.base=p.OPTIONAL_HEADER.ImageBase;self.last=p.sections[-1];self.keep=p.sections[-2]
        assert self.last.Name.rstrip(b'\0')==b'.reloc'
        assert p.OPTIONAL_HEADER.SectionAlignment==p.OPTIONAL_HEADER.FileAlignment<=4096
        assert all(s.VirtualAddress==s.PointerToRawData for s in p.sections)
        assert self.keep.VirtualAddress+self.keep.SizeOfRawData==self.last.VirtualAddress
        self.data=bytearray(data[:self.last.VirtualAddress]);self.relocs=set()
        for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
            for e in b.entries:
                if e.type:
                    assert e.type==3 and e.rva not in self.relocs
                    self.relocs.add(e.rva)
        self.original_relocs=set(self.relocs)
    def alloc(self,content,alignment=4):
        self.data.extend(bytes((-len(self.data))%alignment));rva=len(self.data)
        self.data.extend(content);return rva
    def reserve(self,size,alignment=4):return self.alloc(bytes(size),alignment)
    def directory(self,index,rva,size):
        d=self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[index]
        struct.pack_into('<II',self.data,d.get_field_absolute_offset('VirtualAddress'),rva,size)
    def exports(self,new):
        p=self.pe;e=p.DIRECTORY_ENTRY_EXPORT;old=e.struct
        assert all(not s.forwarder for s in e.symbols)
        funcs=list(struct.unpack('<'+'I'*old.NumberOfFunctions,p.get_data(old.AddressOfFunctions,old.NumberOfFunctions*4)))
        names=[]
        oldnames=struct.unpack('<'+'I'*old.NumberOfNames,p.get_data(old.AddressOfNames,old.NumberOfNames*4))
        ords=struct.unpack('<'+'H'*old.NumberOfNames,p.get_data(old.AddressOfNameOrdinals,old.NumberOfNames*2))
        for rva,n in zip(oldnames,ords):names.append((p.get_string_at_rva(rva),rva,n))
        for name,target in new.items():
            encoded=name.encode('ascii');assert not any(x[0]==encoded for x in names)
            string=self.alloc(encoded+b'\0',1);names.append((encoded,string,len(funcs)));funcs.append(target)
        names.sort()
        header=self.reserve(40)
        eat=self.alloc(struct.pack('<'+'I'*len(funcs),*funcs))
        npt=self.alloc(struct.pack('<'+'I'*len(names),*(x[1] for x in names)))
        ot=self.alloc(struct.pack('<'+'H'*len(names),*(x[2] for x in names)),2)
        struct.pack_into('<IIHHIIIIIII',self.data,header,old.Characteristics,old.TimeDateStamp,old.MajorVersion,
          old.MinorVersion,old.Name,old.Base,len(funcs),len(names),eat,npt,ot)
        self.directory(0,header,len(self.data)-header)
        return new
    def imports(self,names):
        p=self.pe;entries=[]
        for entry in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]):
            s=entry.struct;lookup=s.OriginalFirstThunk
            if not lookup:
                vals=[]
                for imp in entry.imports:
                    if imp.import_by_ordinal:vals.append(0x80000000|imp.ordinal)
                    else:vals.append(self.alloc(struct.pack('<H',0)+imp.name+b'\0',2))
                lookup=self.alloc(struct.pack('<'+'I'*(len(vals)+1),*vals,0))
            entries.append((lookup,0,0,s.Name,s.FirstThunk))
        dll=self.alloc(b'ntoskrnl.exe\0',1)
        vals=[self.alloc(b'\0\0'+name.encode('ascii')+b'\0',2) for name in names]
        thunk=struct.pack('<'+'I'*(len(vals)+1),*vals,0)
        lookup=self.alloc(thunk);iat=self.alloc(thunk)
        entries.append((lookup,0,0,dll,iat));descriptor=self.alloc(b''.join(struct.pack('<IIIII',*e) for e in entries)+bytes(20))
        self.directory(1,descriptor,(len(entries)+1)*20)
        # Old bound-address hints cannot describe the rewritten imports.
        if len(p.OPTIONAL_HEADER.DATA_DIRECTORY)>11:self.directory(11,0,0)
        return {name:iat+i*4 for i,name in enumerate(names)}
    def lock_prefixes(self,mapping):
        config=getattr(self.pe,'DIRECTORY_ENTRY_LOAD_CONFIG',None)
        old=getattr(config.struct,'LockPrefixTable',0) if config else 0
        if not old:return []
        at=old-self.base;values=[];rows=[]
        for index in range(100000):
            value=int.from_bytes(self.pe.get_data(at+index*4,4),'little')
            if not value:break
            original=value-self.base;new=mapping.get(original,original)
            prefix=self.pe.get_data(original,1)
            assert prefix in [b'\xf0',b'\x90'] # An installed UP image may already contain NOP.
            assert self.data[new:new+1]==prefix,('LockPrefixTable would modify detour bytes',hex(original),hex(new))
            values.append(self.base+new);rows.append({'original_rva':original,'new_rva':new})
        else:raise AssertionError('Unterminated LockPrefixTable')
        table=self.alloc(struct.pack('<'+'I'*(len(values)+1),*values,0))
        for index in range(len(values)):self.relocs.add(table+index*4)
        field=config.struct.get_field_absolute_offset('LockPrefixTable')
        struct.pack_into('<I',self.data,field,self.base+table);self.relocs.add(field)
        return rows
    def finish(self):
        p=self.pe;a=p.OPTIONAL_HEADER.FileAlignment
        # Rebuild all old HIGHLOW fixups except overwritten instruction bytes,
        # plus copied-operand fixups at their new addresses.
        pages=collections.defaultdict(list)
        for rva in sorted(self.relocs):pages[rva&~4095].append(0x3000|(rva&4095))
        blocks=[]
        for page,values in sorted(pages.items()):
            if len(values)%2:values.append(0)
            blocks.append(struct.pack('<II',page,8+len(values)*2)+struct.pack('<'+'H'*len(values),*values))
        reloc=b''.join(blocks);new=self.alloc(reloc,a)
        old_directory=p.OPTIONAL_HEADER.DATA_DIRECTORY[5]
        assert old_directory.VirtualAddress==self.last.VirtualAddress
        old_tail=old_directory.VirtualAddress+old_directory.Size
        old_overlay=self.last.PointerToRawData+self.last.SizeOfRawData
        tail=self.original[old_tail:old_overlay]
        if self.discard_empty_reloc_padding and not any(tail):
            # Materialized file-alignment padding is not live image data. Keep
            # its omission opt-in: system DLLs may have no spare page before
            # the next reserved system image. Debug data must not live here.
            for d in getattr(p,'DIRECTORY_ENTRY_DEBUG',[]):
                assert not old_tail<=d.struct.AddressOfRawData<old_overlay
                assert not old_tail<=d.struct.PointerToRawData<old_overlay
            tail=b''
        new_tail=self.alloc(tail,1)
        self.data.extend(bytes((-len(self.data))%a))
        overlay=self.original[self.last.PointerToRawData+self.last.SizeOfRawData:]
        overlay_at=len(self.data);self.data.extend(overlay)
        self.data[self.keep.get_field_absolute_offset('Name'):self.keep.get_field_absolute_offset('Name')+8]=b'.386fix\0'
        for field in ['Misc_VirtualSize','SizeOfRawData']:
            struct.pack_into('<I',self.data,self.keep.get_field_absolute_offset(field),new-self.keep.VirtualAddress)
        struct.pack_into('<I',self.data,self.keep.get_field_absolute_offset('Characteristics'),0xe8000060 if self.nonpaged else 0xe0000060)
        for field in ['VirtualAddress','PointerToRawData']:struct.pack_into('<I',self.data,self.last.get_field_absolute_offset(field),new)
        struct.pack_into('<I',self.data,self.last.get_field_absolute_offset('Misc_VirtualSize'),len(reloc)+len(tail))
        struct.pack_into('<I',self.data,self.last.get_field_absolute_offset('SizeOfRawData'),align(len(reloc)+len(tail),a))
        self.directory(5,new,len(reloc))
        struct.pack_into('<I',self.data,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),align(new+len(reloc)+len(tail),a))
        struct.pack_into('<I',self.data,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),p.OPTIONAL_HEADER.SizeOfCode+new-self.last.VirtualAddress)
        # Preserve/debug overlay, correcting file pointers when it moved.
        for debug in getattr(p,'DIRECTORY_ENTRY_DEBUG',[]):
            if old_tail<=debug.struct.AddressOfRawData<old_overlay:
                struct.pack_into('<I',self.data,debug.struct.get_field_absolute_offset('AddressOfRawData'),new_tail+debug.struct.AddressOfRawData-old_tail)
            if old_tail<=debug.struct.PointerToRawData<old_overlay:
                struct.pack_into('<I',self.data,debug.struct.get_field_absolute_offset('PointerToRawData'),new_tail+debug.struct.PointerToRawData-old_tail)
            elif debug.struct.PointerToRawData>=old_overlay:
                struct.pack_into('<I',self.data,debug.struct.get_field_absolute_offset('PointerToRawData'),overlay_at+debug.struct.PointerToRawData-old_overlay)
        struct.pack_into('<I',self.data,p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),0)
        result=pefile.PE(data=self.data)
        struct.pack_into('<I',self.data,p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),result.generate_checksum())
        result=pefile.PE(data=self.data);assert result.verify_checksum()
        return bytes(self.data)
