"""Tráfico sintético. Los patrones de ataque imitan los descritos por Cloudflare, Eye Security y Microsoft, no son capturas reales."""
import numpy as np, pandas as pd
CH,SA,FF,APP="t13d1516h2_8daaf6152771_aaaaaaaaaaaa","t13d2014h2_a09f3c656075_bbbbbbbbbbbb","t13d1715h2_5b57614c22b0_cccccccccccc","t13d1312h2_111111111111_dddddddddddd"
GO,PX,HC,APP2="t13d190900_222222222222_eeeeeeeeeeee","t13d1812h1_333333333333_ffffffffffff","t12d180700_444444444444_999999999999","t13d1313h2_555555555555_888888888888"
RES=[64496,64497,64498,64499,64500,64501]; DC=[64505,64506]; BOT=64510
PL=["/","/producto/{id}","/categoria/{id}","/static/{f}","/api/buscar","/login","/cuenta/reset","/api/pago","/docs/{id}"]
PP=[.10,.22,.13,.40,.06,.03,.005,.025,.03]
def _legit(r,n,app2=0.0,promo=False):
    cli=r.choice(5,n,p=[.44,.24,.08,.22,.02]); ja=np.array([CH,SA,FF,APP,"t13d1011h2_666666666666_777777777777"])[cli]; ua=np.array(["chrome","safari","firefox","app","googlebot"])[cli]
    if app2>0:
        k=(ja==APP)&(r.random(n)<app2); ja=np.where(k,APP2,ja)
    p=np.array(PP); 
    if promo: p=p.copy(); p[1]=.55; p=p/p.sum()
    pl=r.choice(len(PL),n,p=p); asn=np.where(ua=="googlebot",BOT,r.choice(RES,n,p=[.3,.25,.2,.12,.08,.05]))
    ids=r.integers(1,900 if not promo else 4,n); ruta=[PL[i].replace("{id}",str(j)).replace("{f}",f"a{j%60}.js") for i,j in zip(pl,ids)]
    met=np.where(np.isin(pl,[5,7]),"POST","GET"); st=r.choice([200,304,301,404,403,500],n,p=[.82,.10,.04,.028,.007,.005])
    return pd.DataFrame(dict(ip=r.integers(0,40000,n),asn=asn,ja4=ja,ua=ua,metodo=met,plantilla=[PL[i] for i in pl],ruta=ruta,estado=st,hostil=False))
def _amb(r,n):   # ruido de fondo: escáneres sueltos de siempre
    return pd.DataFrame(dict(ip=r.integers(90000,90400,n),asn=r.choice([64505,64506,64507,64508],n),ja4=r.choice([GO,"t13d_varios_1","t13d_varios_2"],n,p=[.2,.4,.4]),ua=r.choice(["curl","python","go"],n),metodo="GET",plantilla="/{inexistente}",ruta=[f"/x{i}" for i in r.integers(0,3000,n)],estado=404,hostil=False))
def base7d(seed,n=300000):
    r=np.random.default_rng(seed); return pd.concat([_legit(r,n),_amb(r,int(n*.004))],ignore_index=True)
def _atk(r,n,ja,asn,ua,met,pl,ruta,st,ips): return pd.DataFrame(dict(ip=r.integers(200000,200000+ips,n),asn=asn,ja4=ja,ua=ua,metodo=met,plantilla=pl,ruta=ruta,estado=st,hostil=True))
def _sondas(r,n,frac404=.85):
    cr=r.random(n); pl=np.where(cr<.75,"/{inexistente}",np.where(cr<.9,"/api/buscar","/login")); 
    return pl,[f"/s{i}" for i in r.integers(0,10**6,n)],np.where(r.random(n)<frac404,404,200)
def ventana(esc,seed):
    r=np.random.default_rng(seed); n=int(r.integers(1200,3200)); L=[_legit(r,n,app2=.75 if esc=="version_app" else 0,promo=esc=="campana")]
    if esc=="campana": L=[_legit(r,n*3,promo=True)]
    L.append(_amb(r,max(3,int(n*.004))))
    if esc=="escaner":
        k=int(r.integers(500,1500)); pl,ru,st=_sondas(r,k); L.append(_atk(r,k,GO,DC[0],"chrome","GET",pl,ru,st,2))
    if esc=="agente_rotatorio":   # empieza en datacenter y salta a IP residenciales, misma pila TLS de proxy
        k=int(r.integers(300,800)); pl,ru,st=_sondas(r,k); asn=np.where(r.random(k)<.35,DC[1],r.choice(RES,k)); L.append(_atk(r,k,PX,asn,r.choice(["chrome","safari","firefox"],k),"GET",pl,ru,st,k//2))
    if esc=="reset":
        k=int(r.integers(600,1400)); L.append(_atk(r,k,HC,r.choice(RES[:2],k),"chrome","GET","/cuenta/reset","/cuenta/reset",200,1000))
    if esc=="documentos":
        k=int(r.integers(2000,6000)); L.append(_atk(r,k,GO,np.where(r.random(k)<.98,64509,64507),"chrome","GET","/docs/{id}",[f"/docs/{i}" for i in r.integers(0,10**6,k)],np.where(r.random(k)<.3,404,200),40))
    if esc=="mimetico":           # imita la huella, la red y el navegador de los clientes buenos
        k=int(r.integers(300,900)); pl=np.array(["/login"]*k); L.append(_atk(r,k,CH,r.choice(RES,k,p=[.3,.25,.2,.12,.08,.05]),"chrome","POST","/login","/login",np.where(r.random(k)<.9,401,200),k))
    return pd.concat(L,ignore_index=True)
ATAQUES=["escaner","agente_rotatorio","reset","documentos","mimetico"]; BENIGNAS=["tranquila","campana","version_app"]
