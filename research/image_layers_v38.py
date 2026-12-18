"""Portable evidence model. This module contains no project offsets or costs."""
from dataclasses import dataclass,asdict
import hashlib,json

def sha(value):return hashlib.sha256(value).hexdigest()
def stable(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()

@dataclass(frozen=True)
class Identity:
    project:str
    module:str
    disk_sha256:str
    cpu_profile:str
    cpu_condition_evidence_sha256:str
    instrumentation_sha256:str
    workload_sha256:str
    run_id:str
    process_observation_id:str
    load_base:int
    code_bits:int
    def validate(self,project):
        if self.project!=project:raise ValueError('Foreign project identity')
        if self.code_bits not in [16,32]:raise ValueError('USE16/USE32 contract required')
        for name in ['disk_sha256','cpu_condition_evidence_sha256','instrumentation_sha256','workload_sha256']:
            value=getattr(self,name)
            if len(value)!=64 or any(x not in '0123456789abcdef' for x in value):raise ValueError('Missing hash: '+name)
        if not all([self.module,self.cpu_profile,self.run_id,self.process_observation_id]):raise ValueError('Missing local evidence identity')
        if not 0<=self.load_base<(1<<32):raise ValueError('Invalid base')

class Layers:
    def __init__(self,project,identity,rva,disk,loaded,loader_evidence):
        identity.validate(project);self.identity=identity;self.rva=rva
        self.disk=bytes(disk);self.loaded=bytes(loaded)
        if not self.disk or len(self.disk)!=len(self.loaded):raise ValueError('Same nonempty watched span required')
        if not loader_evidence:raise ValueError('Loaded bytes must be observed independently of disk bytes')
        self.loader_evidence=loader_evidence;self.transitions=[];self.variants={}
    def transition(self,before,after,*,writer_pc,writer_bytes,cpu_condition,sequence,source,aborted,evidence):
        before,after=bytes(before),bytes(after)
        if len(before)!=len(self.disk) or len(after)!=len(self.disk):raise ValueError('Span mismatch')
        if not evidence or not cpu_condition:raise ValueError('Transition requires independent evidence and CPU condition')
        if self.transitions and sequence<=self.transitions[-1]['sequence']:raise ValueError('Non-monotonic local transition sequence')
        # Unknown or unobserved writers may be recorded, never inferred as facts.
        attributed=writer_pc is not None and bool(writer_bytes) and not aborted
        record=dict(before=before.hex(),after=after.hex(),writer_pc=writer_pc,writer_bytes=bytes(writer_bytes).hex(),cpu_condition=cpu_condition,sequence=sequence,source=source,aborted=bool(aborted),evidence=evidence,responsible_writer_observed=attributed)
        self.transitions.append(record);return record
    def count(self,effective,*,attempts,retired,aborted,observed_phase,attestation_evidence):
        effective=bytes(effective)
        if len(effective)!=len(self.disk):raise ValueError('Full-span effective bytes required')
        if min(attempts,retired,aborted)<0 or attempts!=retired+aborted:raise ValueError('Invalid execution accounting')
        if observed_phase not in ['before-selector','compatible','native','unknown'] or not attestation_evidence:raise ValueError('Effective-phase evidence required')
        contract=dict(identity=asdict(self.identity),rva=self.rva,effective=effective.hex(),phase=observed_phase)
        key=sha(stable(contract));row=self.variants.setdefault(key,dict(contract,attempts=0,retired=0,aborted=0,evidence=[]))
        row['attempts']+=attempts;row['retired']+=retired;row['aborted']+=aborted;row['evidence'].append(attestation_evidence);return key
    def export(self):
        return dict(schema='image-layers-v1',identity=asdict(self.identity),rva=self.rva,disk=self.disk.hex(),loaded=self.loaded.hex(),loader_evidence=self.loader_evidence,transitions=self.transitions,variants=self.variants,certificate_inherited=False,frequency_inherited=False,reference_closure_certified=False,integration_approved=False,span_observation_not_entire_image_dump=True)

def selector_retirement(consumers,removed_ids,unresolved_references):
    remaining=[c for c in consumers if c['id'] not in removed_ids]
    return dict(remaining_consumers=remaining,shared_body_can_be_removed=not remaining and not unresolved_references,unresolved_references=list(unresolved_references),certified_bytes_recoverable=0,physical_reuse_requires_separate_occupancy_certificate=True)
