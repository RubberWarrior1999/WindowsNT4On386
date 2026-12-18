from v58_common import *
from MDL_owner_key_v58 import owner_key
from copy import deepcopy

def main():
    raw=[0x80010000,6,0x80020000,3,2,2,4,0x80020000,3,2,100,0,200,0,2,4]
    key=[raw[0],raw[7],raw[5],raw[6],raw[10],raw[11],raw[12],raw[13],1]
    valid=dict(cpl=3,identity=key,owner_identity58=dict(schema='NT4-owner-58',reason=0,read_mask=0xffff,identity=key,raw=raw,APC_process=raw[2],APC_PID=raw[4],legacy_relation=1))
    cases=[]
    def check(name,event,expected):
        result,reason=owner_key(event);passed=(result is not None)==expected;assert passed,(name,reason)
        cases.append(dict(name=name,eligible=result is not None,reason=reason,passed=passed))
    check('qualified normal',deepcopy(valid),True)
    e=deepcopy(valid);e['identity']=[0]*9;e['owner_identity58']['raw'][2]=0x80030000;e['owner_identity58']['raw'][4]=8;e['owner_identity58'].update(APC_process=0x80030000,APC_PID=8,legacy_relation=2);check('valid attached current process different from owner',e,True)
    e=deepcopy(valid);e['owner_identity58']['raw'][2]=0x80030000;e['owner_identity58']['APC_process']=0x80030000;check('ambiguous duplicate PID objects',e,False)
    for label,mutate in [
        ('schema missing',lambda e:e.pop('owner_identity58')),
        ('unqualified owner preserved',lambda e:e['owner_identity58']['identity'].__setitem__(8,0)),
        ('missing raw field',lambda e:e['owner_identity58']['raw'].pop()),
        ('missing read bit',lambda e:e['owner_identity58'].__setitem__('read_mask',0xfffe)),
        ('wrong kernel type',lambda e:e['owner_identity58']['raw'].__setitem__(1,5)),
        ('wrong owner type',lambda e:e['owner_identity58']['raw'].__setitem__(8,2)),
        ('PID mismatch',lambda e:e['owner_identity58']['raw'].__setitem__(9,3)),
        ('zero process birth',lambda e:e['owner_identity58']['raw'].__setitem__(10,0)),
        ('thread older than owner',lambda e:e['owner_identity58']['raw'].__setitem__(12,50)),
        ('TEB mismatch',lambda e:e['owner_identity58']['raw'].__setitem__(14,3)),
        ('legacy conflict',lambda e:e['identity'].__setitem__(1,0x80030000)),
        ('unsupported CPL',lambda e:e.__setitem__('cpl',1))]:
        e=deepcopy(valid);mutate(e);check(label,e,False)
    e=deepcopy(valid);e['cpl']=0;e['owner_identity58']['read_mask']=0x3fff;e['owner_identity58']['raw'][14:16]=[0,0];check('CPL0 does not invent TEB identity',e,True)
    emit('MDL-owner/key-qualification.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),key_source_sha256=sha(ROOT/'MDL_owner_key_v58.py'),cases=cases,passed=True,
        legacy_and_new_schema_never_silently_merged=True,ambiguities_censored=True,
        no_global_object_lifetime_or_timestamp_uniqueness_certificate=True))
    print('Owner correlation key',len(cases),'fail-closed cases pass; attachment separated, ambiguity censored',flush=True)

if __name__=='__main__':main()
