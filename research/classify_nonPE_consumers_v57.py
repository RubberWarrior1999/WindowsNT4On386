from v57_common import *
from delta_reader_v57 import DeltaDisk,DeltaFAT16
from collections import Counter


def main():
    inventory=read(OUT/'context-zero20/import-consumers/inventory.json');checkpoint=ROOT/inventory['source_checkpoint'];fs=DeltaFAT16(DeltaDisk(checkpoint,'disk-cas-lab.img'));rows=[]
    try:
        for row in inventory['unparsed']:
            raw=fs.content(row['path']);assert raw[:2]==b'MZ';off=struct.unpack_from('<I',raw,60)[0]if len(raw)>=64 else None;signature=raw[off:off+4]if off is not None and off+4<=len(raw)else b''
            kind={b'NE':'NE',b'LE':'LE',b'LX':'LX'}.get(signature[:2],'MZ_WITHOUT_RECOGNIZED_NEW_HEADER')
            known=row['path'].endswith('/U40BAD.DLL')and raw==b'MZ'+bytes(126)
            if known:kind='INTENTIONAL128BYTE_BAD_LOADER_FIXTURE'
            rows.append(dict(path=row['path'],bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),e_lfanew=off,signature_hex=signature.hex(),classification=kind,
                NE_target_system_byte=raw[off+0x36]if kind=='NE'and off+0x36<len(raw)else None,known_lab_fixture=known))
    finally:fs.close()
    assert len(rows)==31
    emit('context-zero20/import-consumers/nonPE-classification.json',dict(time_UTC=utcnow(),source_inventory_sha256=sha(OUT/'context-zero20/import-consumers/inventory.json'),
        checkpoint=str(checkpoint.relative_to(ROOT)),checkpoint_sha256=sha(checkpoint),ZIP_CRC_base_and_reconstruction_SHA256_verified=True,
        classified=rows,counts=dict(Counter(r['classification']for r in rows)),
        PE_parse_failure_not_assumed_file_corruption=True,legacy_headers_not_forced_through_PE_import_parser=True,
        no_exclusion_of_WOW_thunks_or_indirect_execution_or_code_as_data_readers=True,
        no_new_VM_or_CPU_test_WORK_access_disk_copy_or_binary_modification=True))
    print('31nonPE MZ classifications',dict(Counter(r['classification']for r in rows)),flush=True)


if __name__=='__main__':main()
