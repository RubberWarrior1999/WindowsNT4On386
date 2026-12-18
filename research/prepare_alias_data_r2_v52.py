"""Correct the odd pointer and choose an existing font with a verified U+03D6 glyph."""
from v52_common import *
import build_guest_v50 as builder
from inspect_installed_boot import FAT16
def main():
    source=ROOT/'GDI_alias_data_v52.c';text=source.read_text()
    replacements=[('base52+7','base52+6'),('WCHAR a=0xc603,b=0x00c6;','WCHAR a=0x03d6,b=0xc644;'),
      ('DWORD fonts[3]={SYSTEM_FONT,ANSI_VAR_FONT,DEFAULT_GUI_FONT};',
       'HFONT unicode=CreateFontA(-24,0,0,0,400,FALSE,FALSE,FALSE,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,DEFAULT_QUALITY,DEFAULT_PITCH,"Lucida Sans Unicode");DWORD fonts[3]={SYSTEM_FONT,ANSI_VAR_FONT,DEFAULT_GUI_FONT};'),
      ('HGDIOBJ f=GetStockObject(fonts[font]);','HGDIOBJ f=font==0?(HGDIOBJ)unicode:GetStockObject(fonts[font]);'),
      ('SelectObject(dc,f);for(DWORD test=', 'SelectObject(dc,f);GetTextFaceA(dc,32,(char*)&J[512+font*32]);for(DWORD test='),
      ('DeleteObject(bitmap);DeleteDC(dc);','DeleteObject(bitmap);DeleteDC(dc);if(unicode)DeleteObject(unicode);')]
    for old,new in replacements:assert text.count(old)==1,old;text=text.replace(old,new)
    target=ROOT/'GDI_alias_data_r2_v52.c';put(target,text.encode());builder.OUT=OUT;builder.PREV=ROOT/'performance-v49'
    record=builder.build(target,OUT/'GDI-alias-data-lab-r2');emit('GDI-alias-data-r2-build.json',record)
    fs=FAT16(ROOT/'performance-v50/directdraw-s3-386-r1/vm/disk-cas-lab.img')
    try:font=fs.content('/WINNT/FONTS/L_10646.TTF')
    finally:fs.close()
    assert hashlib.sha256(font).hexdigest()=='8e03e8c39b91d35dfbe5a91f5f2cb6b9afc25d6eaf71363457dfd2a68b71eac4'
    emit('GDI-alias-data-r2-predeclared.json',dict(parent_source_sha256=sha(source),source_sha256=sha(target),
      correction='Use WORD-aligned window+6, not odd window+7. R1 rejection does not establish an alias regression.',
      window_pointer_offset=6,old_WCHAR=0x03d6,new_WCHAR=0xc644,
      existing_font='/WINNT/FONTS/L_10646.TTF',font_sha256=hashlib.sha256(font).hexdigest(),
      selected_font_face_must_be_recorded=True,U03D6_font_cmap_glyph=764,UC644_font_cmap_glyph=0,
      no_new_font_installed=True,no_previous_result_erased=True,
      reuses_same_private_disks_after_verified_compact_checkpoint=True,additional_full_disk_copies=0,
      timing=False,canonical_GDI_replaced=False))
    print('Aligned code-data fixture r2 prepared',flush=True)
if __name__=='__main__':main()
