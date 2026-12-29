"""Pasa casos.json por un modelo local de Ollama. Uso: python3 casos.py && python3 jurado.py [modelo] [url]"""
import collections, json, sys, time, urllib.request
modelo = sys.argv[1] if len(sys.argv) > 1 else "qwen4:35b-a3b"
url = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:11434"
cuenta, t = collections.defaultdict(collections.Counter), []
for c in json.load(open("casos.json")):
    q = urllib.request.Request(url + "/api/generate", json.dumps(dict(model=modelo, prompt=c["p"], stream=False, think=False,
        format="json", options=dict(temperature=0.4, num_predict=160))).encode(), {"Content-Type": "application/json"})
    a = time.time(); r = json.load(urllib.request.urlopen(q, timeout=170))["response"]; t.append(time.time() - a)
    try: v = json.loads(r).get("veredicto", "roto")
    except ValueError: v = "roto"
    cuenta["|".join(c["id"].split("|")[:2])][v] += 1; print(c["id"], round(t[-1], 1), r, flush=True)
for k, v in cuenta.items(): print(k, dict(v))
print("mediana s", round(sorted(t)[len(t)//2], 1))
