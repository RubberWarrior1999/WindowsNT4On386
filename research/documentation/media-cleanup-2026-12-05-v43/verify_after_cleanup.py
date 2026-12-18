"""Verify preserved historical seals after authorized test-media deletion."""
from restore_images import *
from pack_images import allocated,publish

def main():
    manifest=read(HERE/'manifest.json');result=read(HERE/'cleanup-result.json');roundtrip=read(HERE/'roundtrip-verification.json')
    assert result['phase']=='complete' and all(r['deleted'] for r in result['files']) and roundtrip['passed'] and len(roundtrip['entries'])==30
    assert all(not Path(r['path']).exists()for r in manifest['entries'])
    cache={}
    def checked(path,expected):
        p=Path(path).resolve()
        if p not in cache:cache[p]=sha(p)
        assert cache[p]==expected,('Preserved artifact changed',p)
        return dict(path=str(p),sha256=expected,passed=True)
    preserved=[checked(r['path'],r['sha256'])for r in manifest['retained']]
    seals=[]
    for relative in ['superopt-v40/EVIDENCE-SEAL.json','superopt-v41/EVIDENCE-SEAL.json','atomic-ras-v42/EVIDENCE-SEAL.json','atomic-ras-v42/SUPPLEMENT-SEAL.json','superopt-v43/EVIDENCE-SEAL.json']:
        file=ROOT/relative;value=read(file);rows=[]
        for row in value['artifacts']:
            p=Path(row['path']);p=p if p.is_absolute() else ROOT/p;rows.append(checked(p,row['sha256']))
        seals.append(dict(path=relative,sha256=sha(file),artifacts_checked=len(rows),passed=True))
    for e in manifest['entries']:
        if e['kind']=='delta':checked(HERE/e['capsule'],e['capsule_sha256'])
    archive_files=[p for p in HERE.rglob('*')if p.is_file() and '__pycache__' not in p.parts]
    package_allocated=sum(allocated(p)for p in archive_files);net=manifest['allocated_bytes_to_remove']-package_allocated
    value=dict(passed=True,deleted_images=30,deleted_ISOs=0,logical_bytes_removed=manifest['logical_bytes_to_remove'],disk_allocated_bytes_removed=manifest['allocated_bytes_to_remove'],
        recovery_folder_allocated_bytes_before_this_report=package_allocated,estimated_net_physical_saving_bytes=net,
        free_before=result['free_before'],free_after=result['free_after'],volume_free_delta_not_exclusively_attributable_to_this_task=True,
        exact_disk_roundtrips=30,ISO_v25_exact_roundtrip=True,retained=preserved,historical_seals=seals,latest_VM=manifest['latest_VM'],latest_ISO=manifest['latest_ISO'],reference_inputs_retained=True)
    publish(HERE/'post-cleanup-integrity.json',value)
    text=f'''# Resultado de la limpieza NT4\n\nSe eliminaron 30 imágenes antiguas de prueba después de restaurarlas y verificar su SHA-256. Se conservaron la VM v43 B6 más reciente, la única ISO NT4 vigente y las bases/referencias necesarias para regenerar los medios.\n\n- Tamaño lógico retirado: {manifest['logical_bytes_to_remove']:,} bytes ({manifest['logical_bytes_to_remove']/2**30:.2f} GiB).\n- Asignación NTFS retirada: {manifest['allocated_bytes_to_remove']:,} bytes.\n- Paquete de recuperación y documentación: aproximadamente {package_allocated/2**20:.2f} MiB asignados.\n- Ahorro físico neto estimado por asignación: {net/2**20:.2f} MiB ({net/2**30:.2f} GiB). Los originales ya tenían compresión NTFS.\n- Restauraciones verificadas antes de borrar: 30 discos y la ISO v25 completa.\n- Referencias protegidas y evidencias v40–v43: verificadas y sin cambios.\n\nNo había ISO NT4 antigua adicional: se borraron cero ISO. Los otros proyectos permanecen fuera del ámbito. La diferencia de espacio libre global no se usa como ahorro exclusivo porque hay actividad concurrente en el volumen.\n\nLas instrucciones y ejemplos están en [REGENERACION-ES.md](REGENERACION-ES.md). Los deltas dependen de las tres bases congeladas de `superopt-v35/workload-runtime/vm`, que se conservan intactas. Para volver a abrir herramientas que requieren un disco retirado, restaure primero su caso con `restore_images.py restore-vm`.\n'''
    (HERE/'RESULTADO-ES.md').write_text(text,encoding='utf-8')
    files=[p for p in HERE.rglob('*')if p.is_file() and '__pycache__' not in p.parts and p.name!='RECOVERY-SEAL.json']
    publish(HERE/'RECOVERY-SEAL.json',dict(artifacts=[dict(path=str(p.relative_to(ROOT)),sha256=sha(p),size=p.stat().st_size)for p in sorted(files)],base_dependencies=manifest['base_dependencies'],passed=True))
    print(json.dumps(dict(deleted=30,logical_GiB=manifest['logical_bytes_to_remove']/2**30,estimated_net_physical_MiB=net/2**20,old_seals=seals,passed=True),indent=2),flush=True)

if __name__=='__main__':main()
