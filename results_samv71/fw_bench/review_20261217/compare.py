import os
import csv,re,sys,statistics as st
import os; D=os.path.dirname(os.path.abspath(__file__))+'/'
R=os.path.normpath(os.path.join(D, '..'))+'/'
pairs=[('rv_run_O2.serial',R+'intfix_20261210/run_O2/summary.csv'),
       ('rv_ext_O2.serial',R+'intfix_20261210/ext_O2/summary.csv'),
       ('rv_wide_O2.serial',R+'intfix_20261210/wide_O2/summary.csv'),
       ('rv_grid_O2.serial',R+'grid_20261215/summary.csv')]
for s,ref in pairs:
    txt=open(D+s).read()
    cps=float(re.search(r'cps=(\d+)',txt).group(1))
    new={};chk={};bad=0;alloc=0;lost=0
    for line in txt.splitlines():
        if not line.startswith('RES '): continue
        kv=dict(x.split('=',1) for x in line.split()[1:] if '=' in x)
        k=(kv['cfg'],kv['aes'],kv['tw'],kv['cache'])
        new[k]=int(kv['sum'])/int(kv['n'])/cps*1e6
        chk[kv['chk']]=chk.get(kv['chk'],0)+1
        alloc+=int(kv['allocs'])!=0; lost+=int(kv['lost'])
    refm={}
    for r in csv.DictReader(open(ref)):
        if r['opt']!='-O2': continue
        refm[(r['cfg'],r['aes'],r['tw'],r['cache'])]=(float(r['mean_us']),float(r['sd_between_runs_us']),int(r['runs']))
    ds=[];miss=[]
    for k,v in new.items():
        if k not in refm: miss.append(k);continue
        m,sd,n=refm[k]; ds.append(((v-m)/m*100,k,v,m,sd))
    ds.sort(key=lambda x:abs(x[0]),reverse=True)
    a=[abs(d[0]) for d in ds]
    print(f'== {s}: {len(new)} cfgs, matched {len(ds)}, missing {len(miss)}, chk {chk}, allocs!=0 {alloc}, lost {lost}')
    print(f'   |diff| max {max(a):.2f}%  median {st.median(a):.2f}%  >1%: {sum(x>1 for x in a)}  >2%: {sum(x>2 for x in a)}')
    for d in ds[:6]: print(f'   {d[0]:+.2f}%  {d[1]}  new {d[2]:.3f}  ref {d[3]:.3f} (sd {d[4]:.3f})')
    if miss: print('   missing',miss[:5])

# GRID: fastest path per point & Y/D per point
txt=open(D+'rv_grid_O2.serial').read(); cps=float(re.search(r'cps=(\d+)',txt).group(1))
new={}
for line in txt.splitlines():
    if line.startswith('RES '):
        kv=dict(x.split('=',1) for x in line.split()[1:] if '=' in x)
        new[(kv['cfg'],kv['aes'])]=int(kv['sum'])/int(kv['n'])/cps*1e6
ref={(r['cfg'],r['aes']):float(r['mean_us']) for r in csv.DictReader(open(R+'grid_20261215/summary.csv')) if r['opt']=='-O2'}
def fastest(d,aes):
    pts={}
    for (c,a),v in d.items():
        if a!=aes: continue
        cfg,pt=c.rsplit('_',1)
        pts.setdefault(pt,[]).append((v,cfg))
    return {p:min(l)[1] for p,l in pts.items()}, pts
for aes in ('hw','sw'):
    fn,pn=fastest(new,aes); fr,pr=fastest(ref,aes)
    diff=[p for p in fn if fn[p]!=fr.get(p)]
    yd_new=[];ydiff=0
    for p,l in pn.items():
        d=dict((c,v) for v,c in l)
        if 'Y' in d and 'D' in d:
            yd_new.append(d['Y']/d['D'])
    print(aes,'points',len(fn),'fastest differ:',diff,' Y/D new min %.3f max %.3f, D<Y at %d/%d'%(min(yd_new),max(yd_new),sum(x>1 for x in yd_new),len(yd_new)))
