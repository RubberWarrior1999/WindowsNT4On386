"""Exact, bounded, source-bound ISO construction. Never runs guest code."""
from pathlib import Path
from datetime import datetime, timezone
import hashlib,json,os,shutil,struct,zipfile,zlib
import re
import uuid

FORMAT='nt4on386-iso-xor-v1'
BLOCK=65536

def sha(data):return hashlib.sha256(data).hexdigest()
def digest(path):
    with Path(path).open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()
def stamp():return datetime.now(timezone.utc).isoformat()
def default_destinations():
    folder=Path.home()/'Downloads'
    if not folder.is_dir():folder=Path.home()
    token=datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:6]
    name='NT4-386-v25-'+token
    return str(folder/(name+'-work')),str(folder/(name+'.iso'))
def publish(partial,output):
    # Windows rename fails if the destination exists. POSIX link provides the
    # same no-clobber property without exposing an empty destination first.
    if os.name=='nt':os.rename(partial,output)
    else:os.link(partial,output);Path(partial).unlink()
def save(path,data):
    path=Path(path);temp=path.with_name(path.name+'.tmp')
    with temp.open('w',encoding='utf8',newline='\n')as f:
        json.dump(data,f,indent=2,ensure_ascii=False);f.write('\n');f.flush();os.fsync(f.fileno())
    os.replace(temp,path)
def require(condition,message):
    if not condition:raise ValueError(message)
def identity(path,expected):
    require(Path(path).is_file(),'No existe el archivo: '+str(path))
    require(Path(path).stat().st_size==expected['bytes'],'Tamaño de archivo incorrecto: '+str(path))
    require(digest(path)==expected['sha256'],'SHA-256 incorrecto: '+str(path))

def inspect_iso(path):
    """Read ISO volume descriptors and El Torito, independently of mastering."""
    size=Path(path).stat().st_size
    require(size%2048==0,'La ISO no está alineada a sectores')
    pvd=None;catalog_lba=None;terminated=False;views=0
    with Path(path).open('rb')as f:
        for sector in range(16,64):
            f.seek(sector*2048);d=f.read(2048)
            require(len(d)==2048 and d[1:6]==b'CD001' and d[6]==1,'Descriptor ISO inválido')
            if d[0]==255:terminated=True;break
            if d[0]in (1,2):
                little=struct.unpack_from('<I',d,80)[0];big=struct.unpack_from('>I',d,84)[0]
                require(little==big and little*2048==size,'Longitud del volumen incoherente')
                require(d[128:132]==b'\x00\x08\x08\x00','Sector lógico inesperado')
                views+=1
                if d[0]==1:pvd=d
            if d[0]==0 and d[7:30].rstrip(b'\0 ')==b'EL TORITO SPECIFICATION':
                require(catalog_lba is None,'Catálogo de arranque ambiguo')
                catalog_lba=struct.unpack_from('<I',d,71)[0]
        require(terminated and pvd is not None and catalog_lba is not None,'Faltan descriptores o arranque')
        require(0<catalog_lba*2048<size,'Catálogo fuera de la ISO')
        f.seek(catalog_lba*2048);cat=f.read(2048)
        require(len(cat)==2048 and cat[0]==1 and cat[30:32]==b'\x55\xaa' and sum(struct.unpack('<16H',cat[:32]))&65535==0,'Checksum de catálogo incorrecto')
        require(cat[32]==0x88,'Entrada no arrancable')
        count=struct.unpack_from('<H',cat,38)[0];lba=struct.unpack_from('<I',cat,40)[0]
        require(count>0 and lba>0 and lba*2048+count*512<=size,'Imagen de arranque fuera de la ISO')
        f.seek(lba*2048);boot=f.read(count*512)
    return dict(volume_bytes=size,namespace_descriptors=views,volume_label=pvd[40:72].decode('ascii').strip(),boot=dict(catalog_lba=catalog_lba,catalog_sha256=sha(cat),media=cat[33],load_segment=struct.unpack_from('<H',cat,34)[0],sector_count=count,load_rba=lba,loaded_sha256=sha(boot)))

def editions(app):
    catalog=json.loads((Path(app)/'profiles/editions.json').read_text(encoding='utf8'))
    require(catalog['format']=='nt4on386-editions-v1','Catálogo de ediciones no reconocido')
    rows=catalog['editions'];seen=set()
    for r in rows:
        require(r['id']not in seen and r['id']in {'workstation','server','enterprise','terminal-server'},'Edición desconocida o duplicada')
        seen.add(r['id'])
        require(r['state']in {'image-build-verified','awaiting-media-and-validation'},'Estado de edición inválido')
        if r['state']=='image-build-verified':require(isinstance(r['profile'],str)and re.fullmatch('[a-z0-9-]+',r['profile'])is not None,'Identificador de perfil inválido')
        else:require(r['profile']is None,'Una edición pendiente no puede usar un perfil')
    require(seen=={'workstation','server','enterprise','terminal-server'},'Catálogo de ediciones incompleto')
    return rows

def edition_info(app,edition='workstation'):
    rows=editions(app)
    require(edition in {r['id']for r in rows},'Edición no reconocida: '+edition)
    return next(r for r in rows if r['id']==edition)

def load_profile(app,edition='workstation'):
    info=edition_info(app,edition)
    require(info['state']=='image-build-verified',info['display_name']+': pendiente de medios y validación; todavía no hay un perfil de parche admitido')
    p=json.loads((Path(app)/'profiles'/(info['profile']+'.json')).read_text(encoding='utf8'))
    require(p['format']=='nt4on386-profile-v1' and p['id']==info['profile'] and p['edition']==edition,'El perfil no corresponde a la edición seleccionada')
    require(p['source']['bytes']>0 and p['target']['bytes']<=2**30,'Límites del perfil inválidos')
    return p

def integrated_package(app,edition='workstation'):
    profile=load_profile(app,edition);relative=profile['package'].get('resource')
    require(relative=='resources/nt4-v25.nt4patch','El perfil no declara un recurso integrado admitido')
    root=Path(app).resolve();path=(root/relative).resolve()
    require(path.is_relative_to(root),'Recurso fuera de la aplicación')
    identity(path,profile['package']);return path

def package_manifest(package,profile):
    identity(package,profile['package'])
    with zipfile.ZipFile(package)as z:
        require(sorted(z.namelist())==['delta.bin','manifest.json'],'Miembros del parche incorrectos o duplicados')
        info=z.getinfo('manifest.json');delta=z.getinfo('delta.bin')
        require(info.file_size<=2**20 and delta.file_size<=80*2**20,'Paquete demasiado grande')
        m=json.loads(z.read(info))
        require(m['format']in {FORMAT,'nt4on386-iso-xor-v2'} and m['block_bytes']==BLOCK,'Formato de parche no admitido')
        require(m['source']==profile['source'] and m['target']==profile['target'],'El parche pertenece a otro perfil')
        previous=-1;packed=0
        for r in m['blocks']:
            at=r['offset'];length=r['bytes'];n=r['packed_bytes']
            require(isinstance(at,int) and at% BLOCK==0 and at>previous and at<m['target']['bytes'],'Bloque fuera de orden o de límites')
            require(length==min(BLOCK,m['target']['bytes']-at) and 0<n<=BLOCK+256,'Tamaño de bloque inválido')
            require(r['packed_offset']==packed,'Hueco o solapamiento en el delta')
            if m['format']=='nt4on386-iso-xor-v2':
                start=r.get('source_offset')
                require(isinstance(start,int)and 0<=start<=m['source']['bytes']-length,'Referencia de origen fuera de límites')
            previous=at;packed+=n
        require(packed==delta.file_size,'Longitud del delta incorrecta')
    return m

def decode(packed,row):
    d=zlib.decompressobj();raw=d.decompress(packed,row['bytes']+1)
    require(len(raw)==row['bytes'] and d.eof and not d.unused_data and not d.unconsumed_tail,'Bloque comprimido inválido')
    require(sha(raw)==row['xor_sha256'],'Bloque delta corrupto')
    return raw

def paths(source,package,work,output):
    source,package,work,output=map(lambda x:Path(x).resolve(),(source,package,work,output))
    require(source.is_file() and package.is_file(),'Selecciona la ISO y el paquete de parche')
    require(work.parent.is_dir() and output.parent.is_dir(),'Las carpetas padre deben existir')
    require(not work.exists(),'La carpeta de trabajo debe ser nueva')
    require(not work.is_relative_to(source) and not source.is_relative_to(work) and not package.is_relative_to(work),'La carpeta de trabajo contiene una entrada')
    require(output not in (source,package) and not output.is_relative_to(work) and not work.is_relative_to(output),'Usa una salida independiente de entradas y trabajo')
    for p in [output,Path(str(output)+'.partial'),Path(str(output)+'.build.json'),Path(str(output)+'.sha256')]:
        require(not p.exists(),'Ya existe un archivo de salida: '+str(p))
    return source,package,work,output

class Builder:
    def __init__(self,app,source,package,work,output,log=print,profile=None,edition='workstation'):
        self.profile=profile or load_profile(app,edition)
        self.source,self.package,self.work,self.output=paths(source,package,work,output)
        self.log=log
        require(self.output.suffix.lower()=='.iso','La salida debe terminar en .iso')
        self.log('Comprobando identidad de la ISO original…');identity(self.source,self.profile['source'])
        self.log('Comprobando paquete de parche…');self.manifest=package_manifest(self.package,self.profile)
        require(inspect_iso(self.source)==self.profile['source_iso'],'Arranque o metadatos de origen incorrectos')
        self.guard(self.profile['target']['bytes'])
        self.state=dict(format='nt4on386-build-state-v1',started_utc=stamp(),status='preflight',source=str(self.source),package=str(self.package),output=str(self.output),profile=self.profile['id'],edition=edition,target=self.profile['target'],guest_boot_tested=False)
    def guard(self,extra=0):
        minimum=max(35_000_000_000,25*2**30+extra)
        for p in [self.output.parent,self.work.parent]:
            require(shutil.disk_usage(p).free>=minimum,'Espacio insuficiente: se conserva la guarda de 35 GB libres y reserva de 25 GiB')
    def event(self,message):
        self.log(message)
        with (self.work/'BUILD.log').open('a',encoding='utf8')as f:f.write(stamp()+' '+message+'\n')
    def checkpoint(self,status):
        self.state.update(status=status,updated_utc=stamp());save(self.work/'BUILD-STATE.json',self.state)
    def run(self):
        self.work.mkdir()
        partial=Path(str(self.output)+'.partial')
        try:
            save(self.work/'PROFILE.json',self.profile);self.checkpoint('building')
            self.event('Creando la ISO v25 desde el original verificado')
            total=self.profile['target']['bytes'];rows={r['offset']:r for r in self.manifest['blocks']};next_progress=0;h=hashlib.sha256()
            with self.source.open('rb')as source,zipfile.ZipFile(self.package)as z,partial.open('xb')as out,z.open('delta.bin')as delta:
                for at in range(0,total,BLOCK):
                    n=min(BLOCK,total-at);r=rows.get(at)
                    if self.manifest['format']=='nt4on386-iso-xor-v2':
                        start=r['source_offset']if r else at
                        require(start+n<=self.profile['source']['bytes'],'Falta referencia de origen para un bloque añadido')
                        source.seek(start);base=source.read(n);require(len(base)==n,'Lectura de origen incompleta')
                    else:base=source.read(n).ljust(n,b'\0')
                    if r:
                        raw=decode(delta.read(r['packed_bytes']),r)
                        data=bytes(a^b for a,b in zip(base,raw))
                    else:data=base
                    out.write(data);h.update(data)
                    percent=(at+n)*100//total
                    if percent>=next_progress:self.guard();self.event('ISO write: %d%%'%percent);next_progress=percent+5
                require(not delta.read(1),'Datos sobrantes en el delta')
                out.flush();os.fsync(out.fileno())
            require(h.hexdigest()==self.profile['target']['sha256'],'La ISO generada no coincide con la referencia')
            self.checkpoint('written');self.event('Releyendo toda la ISO y verificando El Torito…')
            identity(partial,self.profile['target']);metadata=inspect_iso(partial)
            require(metadata==self.profile['target_iso'],'Metadatos de salida incorrectos')
            identity(self.source,self.profile['source']);identity(self.package,self.profile['package'])
            self.state.update(result_sha256=h.hexdigest(),iso=metadata,source_unchanged=True,package_unchanged=True,reference_identical=True)
            self.checkpoint('ready-to-publish')
            publish(partial,self.output)
            self.checkpoint('complete')
            save(Path(str(self.output)+'.build.json'),self.state)
            with Path(str(self.output)+'.sha256').open('x',encoding='utf8',newline='\n')as f:f.write(h.hexdigest()+'  '+self.output.name+'\n')
            self.event('ISO creada y verificada: '+str(self.output));return self.state
        except BaseException as e:
            self.state.update(error=str(e),failed_stage=self.state['status']);self.checkpoint('interrupted' if isinstance(e,KeyboardInterrupt)else 'failed')
            self.event('Construcción incompleta; conserva el trabajo y la salida parcial. '+str(e));raise

def verify(app,path,edition='workstation'):
    p=load_profile(app,edition);identity(path,p['target']);metadata=inspect_iso(path)
    require(metadata==p['target_iso'],'Metadatos de ISO incorrectos')
    return dict(verified=True,sha256=p['target']['sha256'],bytes=p['target']['bytes'],iso=metadata,guest_boot_tested=False)
