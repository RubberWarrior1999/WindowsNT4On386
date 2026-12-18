"""Use observed frequency to spend synthesis budget on actual hot constants."""
from superopt_v32 import *
def main():
 profile=json.loads((DEST/'frequency-profile.json').read_text());frequency={(r['module'],r['rva']):r for r in profile['candidates']};rows=[]
 for row in json.loads((DEST/'candidates.json').read_text()):
  p=frequency.get((row['module'],row['location']))
  if row['family']!='products' or not p or not p['exact_dynamic_profile_eligible'] or not p['entry_frequency']:continue
  r=dict(row);r.update(synthesize(bytes.fromhex(row['old'])));r['profile']=p;rows.append(r);print('Hot constant resynthesized',row['module'],hex(row['location']),p['entry_frequency'],len(r['alternatives']),flush=True)
 (DEST/'hot-constant-candidates.json').write_text(json.dumps(rows,indent=2)+'\n')
if __name__=='__main__':main()
