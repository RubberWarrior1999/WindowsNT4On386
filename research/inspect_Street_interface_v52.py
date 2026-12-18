"""Tie the localized message to its original COM cast and exact requested IID."""
from v52_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import uuid
def main():
    source=ROOT.parent/'StreetChaves_1.5A/Chaves.exe';raw=source.read_bytes();image=pe(raw);base=image.OPTIONAL_HEADER.ImageBase
    assert sha(source)=='bf3a9f361ea506056a189fc3f453bc5a9a9de08a6f1af4c53f57151e6792bee8'
    image.parse_data_directories(directories=[2]);strings=[]
    for typ in image.DIRECTORY_ENTRY_RESOURCE.entries:
        if typ.id!=6:continue
        for block in typ.directory.entries:
            for lang in block.directory.entries:
                r=lang.data.struct;data=image.get_data(r.OffsetToData,r.Size);at=0
                for n in range(16):
                    size=struct.unpack_from('<H',data,at)[0];at+=2
                    value=data[at:at+size*2].decode('utf-16-le');at+=size*2
                    if 'Necessary' in value or 'DirectX' in value:
                        strings.append(dict(identifier=(block.id-1)*16+n,language=lang.id,value=value,resource_block_RVA=r.OffsetToData))
    message=next(r for r in strings if r['identifier']==65333)
    assert message['value']=='Necessary since DirectX 6'
    assert struct.unpack('<II',image.get_data(0x46240,8))==(0x4b24d8,65333)
    assert struct.unpack('<I',image.get_data(0xb1140,4))[0]==0x446240
    guid=image.get_data(0x5b0ec,16);assert str(uuid.UUID(bytes_le=guid))=='9c59509a-39bd-11d1-8c4a-00c04fd930c5'
    assert image.get_data(0x5b0c4,17).rstrip(b'\0')==b'DirectDrawCreate'
    assert image.get_data(0x5b0e0,10).rstrip(b'\0')==b'DDraw.dll'
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    def instructions(a,b):return[dict(VA=o.address,bytes=o.bytes.hex(),asm=o.mnemonic+' '+o.op_str)for o in md.disasm(image.get_data(a-base,b-a),a)]
    constructor=instructions(0x45af34,0x45b09c);cast=instructions(0x4056f8,0x405722)
    assert any(r['VA']==0x45b01b and r['asm']=='call 0x4056f8'for r in constructor)
    assert any(r['VA']==0x405714 and r['asm']=='call dword ptr [eax]'for r in cast)
    assert any(r['VA']==0x405716 and r['asm']=='test eax, eax'for r in cast)
    emit('Street-DirectX-gate-v52.json',dict(source_sha256=sha(source),message=message,
      message_descriptor_VA=0x446240,message_reference_slot_VA=0x4b1140,
      original_constructor_candidate_VA=0x45af34,constructor=constructor,
      module='DDraw.dll',factory='DirectDrawCreate',factory_call_VA=0x45afbe,
      requested_interface='IDirectDraw4',requested_IID=str(uuid.UUID(bytes_le=guid)),IID_VA=0x45b0ec,
      cast_call_VA=0x45b01b,cast_helper=cast,QueryInterface_call_VA=0x405714,HRESULT_test_VA=0x405716,
      cast_failure_throws_before_minimum_DirectX_message=True,
      actual_route='A nonzero QueryInterface result raises the interface-cast exception; the surrounding Delphi exception handler loads resource 65333 and raises the DirectX message.',
      not_a_numeric_version_comparison_at_this_failure_site=True,
      next_required_call_if_cast_succeeds=dict(vtable_byte_offset=0x2c,method='IDirectDraw4::GetCaps',two_DDCAPS_dwSize_values=0x17c),
      source_game_not_modified=True,interface_or_version_not_faked=True,
      original_game_call_HRESULT_not_captured=True,provider_probe_is_separate=True,
      compatibility_scope='A legitimate layer would need real IDirectDraw4 semantics and subsequent required methods, not just a version value or a fake successful cast. No such layer is admitted or installed here.'))
    print('Original failure site: IDirectDraw4 QueryInterface conversion, resource 65333; game HRESULT still requires observation',flush=True)
if __name__=='__main__':main()
