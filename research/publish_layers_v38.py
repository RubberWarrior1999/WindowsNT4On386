"""Additive methodology adapters; no NT4 offsets/frequencies/certificates exported."""
from pathlib import Path
import hashlib,json,importlib.util
ROOT=Path(__file__).resolve().parent;SHARED=ROOT.parent/'x86-image-layers-v1'
def digest(b):return hashlib.sha256(b).hexdigest()
def put(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    if path.exists():assert path.read_bytes()==data,'Immutable publication differs: '+str(path)
    else:path.write_bytes(data)
def main():
    source=(ROOT/'image_layers_v38.py').read_bytes();put(SHARED/'image_layers.py',source)
    text='''# Capas de imagen y frecuencias locales / Local image layers and frequencies

Distinga bytes del archivo, bytes cargados tras relocaciones/fixups y bytes efectivos después de selectores. Observe cada transición antes/después; registre PC y bytes del escritor, proceso/CR3, fuente/destino, abortos, secuencia temporal y condición de CPU observada. Un manifiesto es una hipótesis de escritor, no una observación dinámica. Conserve escritores desconocidos y lecturas/copias/alias no cubiertos como bloqueos. La ausencia de eventos no cierra referencias.

Count full-span effective byte variants independently, binding image SHA, local CPU evidence, instrumentation, workload, run and observed process interval. CR3 alone is not a process lifetime ID. Never replace byte mismatches with zero-frequency claims. A loaded-span observation is not a full image dump. Unknown states and exceptions remain explicit.

Benchmark original, effective baseline and proposed whole windows independently. Retire a shared selector only after all consumers, executable and data references, reads, copies, relocation/fixup consumers, CPU routes and exception paths are closed. Provisional table capacity is not certified free code or a file-size reduction.

The portable model contains no NT4 RVAs, frequencies, cycle measurements or integration certificates. Each adapter requires its own project's identity and fresh evidence. No image or media is modified by this package.
'''
    put(SHARED/'README.md',text.encode());projects=[Path(p).parents[1] for p in json.loads((ROOT/'superopt-v35/shared-tooling-registration.json').read_text())['projects']];records=[]
    for project in projects:
        name=project.name;folder=project/'image-layers-v1';adapter=f'''from pathlib import Path
import hashlib,importlib.util,json
HERE=Path(__file__).resolve().parent
PROJECT={name!r}
def model():
    manifest=json.loads((HERE/'manifest.json').read_text());source=HERE.parents[1]/'x86-image-layers-v1/image_layers.py'
    if hashlib.sha256(source.read_bytes()).hexdigest()!=manifest['model_sha256']:raise ValueError('Requalify changed model')
    spec=importlib.util.spec_from_file_location('local_image_layers',source);m=importlib.util.module_from_spec(spec)
    import sys;sys.modules[spec.name]=m;spec.loader.exec_module(m);return m
def create(identity,rva,disk,loaded,loader_evidence):
    return model().Layers(PROJECT,identity,rva,disk,loaded,loader_evidence)
'''
        put(folder/'adapter.py',adapter.encode());manifest=dict(project=name,model_sha256=digest(source),frequency_inheritance=False,certificate_inheritance=False,offsets_transferred=False,measurements_transferred=False,media_modified=False)
        put(folder/'manifest.json',(json.dumps(manifest,indent=2)+'\n').encode());put(folder/'README.md',text.encode())
        spec=importlib.util.spec_from_file_location('adapter_'+name.replace('-','_'),folder/'adapter.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);engine=m.model();identity=engine.Identity(name,'local-fixture','a'*64,'local-cpu','b'*64,'c'*64,'d'*64,'local-run','local-process',0,32);result=m.create(identity,0,b'a',b'a','fixture')
        assert not result.export()['frequency_inherited'];records.append(dict(project=name,adapter=str(folder/'adapter.py'),fixture_passed=True,OS_profile_obtained=False))
    put(SHARED/'publication.json',(json.dumps(dict(model_sha256=digest(source),projects=records,external_messages_sent=False),indent=2)+'\n').encode());print('Local methodology adapters verified',len(records),flush=True)
if __name__=='__main__':main()
