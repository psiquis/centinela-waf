import sys,time,json,numpy as np,pandas as pd
from centinela import *; from simula import *
def corre(ini,reps,**kw):
    filas=[]
    for i in range(reps):
        if i%10==0: base=base7d(ini*7+i); import centinela; centinela._cache.clear()
        for e in ATAQUES+BENIGNAS:
            v=ventana(e,ini+i*100+hash_(e)); t=time.perf_counter(); d=propone(v,base,**kw); dt=time.perf_counter()-t
            f=dict(esc=e,decision=d["decision"],ms=dt*1000)
            if "regla" in d:
                f["regla"]="+".join(d["regla"]); 
                m=aplica(v,d["regla"])
                f["hostil_cubierto"]=m[v.hostil.values].mean() if v.hostil.any() else np.nan
                sig=ventana(e if e in BENIGNAS else "tranquila",ini+i*100+hash_(e)+50); leg=~sig.hostil.values   # daño real en la ventana SIGUIENTE
                f["dano_siguiente"]=aplica(sig,d["regla"])[leg].mean()
            filas.append(f)
    return pd.DataFrame(filas)
def hash_(e): return (ATAQUES+BENIGNAS).index(e)+1
if __name__=="__main__":
    ini,reps=int(sys.argv[1]),int(sys.argv[2])
    for nom,kw in {"completo":{},"sin_hostilidad":dict(hostilidad=False),"sin_abstencion":dict(abstencion=False)}.items():
        r=corre(ini,reps,**kw); r.to_csv(f"res_{nom}_{ini}.csv",index=False)
        print("\n==",nom,"n por escenario =",reps); print(pd.crosstab(r.esc,r.decision).to_string())
        if "hostil_cubierto" in r: print(r.groupby("esc")[["hostil_cubierto","dano_siguiente"]].mean().dropna(how="all").round(4).to_string()); print(r.groupby("esc").regla.agg(lambda x:x.value_counts().to_dict()).to_string())
        print("ms mediana",round(r.ms.median(),1))
