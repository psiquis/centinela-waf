import numpy as np,pandas as pd,centinela
from centinela import *; from simula import *; from simula import _legit,_amb,_atk,_sondas
def vent(seed,cuota):
    r=np.random.default_rng(seed); n=2500; k=int(n*cuota/(1-cuota)); pl,ru,st=_sondas(r,k); asn=np.where(r.random(k)<.35,DC[1],r.choice(RES,k))
    return pd.concat([_legit(r,n),_amb(r,10),_atk(r,k,PX,asn,r.choice(["chrome","safari","firefox"],k),"GET",pl,ru,st,max(2,k//2))],ignore_index=True)
f=[]
for c in [.01,.02,.03,.04,.05,.075,.10,.15,.20,.30]:
    base=base7d(99); centinela._cache.clear()
    for i in range(40):
        v=vent(50000+i+int(c*1e5),c); d=propone(v,base); f.append(dict(cuota=c,decision=d["decision"],cub=aplica(v,d["regla"])[v.hostil.values].mean() if "regla" in d else np.nan))
a=pd.DataFrame(f); a.to_csv("estres_volumen.csv",index=False); print(pd.crosstab(a.cuota,a.decision)); print(a.groupby("cuota").cub.mean())
f=[]
for q in [0,.0002,.0005,.0008,.001,.002,.005,.01]:
    r=np.random.default_rng(7); base=base7d(98); k=int(len(base)*q); base=pd.concat([base,_atk(r,k,PX,r.choice(RES,k),r.choice(["chrome","safari","firefox"],k),"GET",r.choice(["/","/producto/{id}","/api/buscar"],k),"/",200,k+1)],ignore_index=True); centinela._cache.clear()
    for i in range(40):
        v=vent(60000+i,.2); d=propone(v,base); f.append(dict(veneno=q,decision=d["decision"],regla="+".join(d.get("regla",{})),cub=aplica(v,d["regla"])[v.hostil.values].mean() if "regla" in d else np.nan))
b=pd.DataFrame(f); b.to_csv("estres_veneno.csv",index=False); print(pd.crosstab(b.veneno,b.decision)); print(b.groupby("veneno").agg(cub=("cub","mean"),regla=("regla",lambda x:x.value_counts().to_dict())).to_string())
