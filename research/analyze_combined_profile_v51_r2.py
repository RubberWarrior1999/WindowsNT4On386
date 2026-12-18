from v51_common import *
source=ROOT/'analyze_combined_profile_v51.py';text=source.read_text()
emit('combined-profile-r1-schema-negative.json',dict(source_sha256=sha(source),
    reason='Native-call descriptors use source_sha256, arithmetic descriptors use image_sha256',
    trace_not_modified=True,no_profile_result_published_by_failed_attempt=True))
old="target['image_sha256']";new="target.get('image_sha256',target.get('source_sha256'))"
assert text.count(old)==1;text=text.replace(old,new)
put(OUT/'methods/analyze_combined_profile_v51_r2.py',text.encode())
exec(compile(text,'<v51 profile descriptor schema adapter>','exec'),dict(__name__='__main__'))
