"""Escaneo con OWASP ZAP de las configuraciones A, B y C.
Requiere ZAP 2.16 o superior y la variable ZAP_HOME (carpeta donde está zap.sh).
ZAP actúa como proxy: ve el login, las cookies y las respuestas (escaneo pasivo) y luego
ataca solo el parámetro de búsqueda con las reglas de XSS reflejado (40012) e inyección SQL (40018)."""
import os, re, sys, time, json, subprocess, collections
import requests, pyotp, urllib3
from zapv2 import ZAPv2
from conexion import BASE, USUARIOS_WEB

urllib3.disable_warnings()
URL = "https://localhost:8443"
PROXY = "http://127.0.0.1:8090"
CONFIGS = {"A": {"SR_ENCABEZADOS": "0", "SR_CODIGO_SEGURO": "0"},
           "B": {"SR_ENCABEZADOS": "1", "SR_CODIGO_SEGURO": "0"},
           "C": {"SR_ENCABEZADOS": "1", "SR_CODIGO_SEGURO": "1"}}

def iniciar_zap():
    zap_dir = os.path.expanduser("~/.sr_zap")
    p = subprocess.Popen([os.path.join(os.environ["ZAP_HOME"], "zap.sh"), "-daemon", "-silent", "-dir", zap_dir,
                          "-host", "127.0.0.1", "-port", "8090", "-config", "api.disablekey=true"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    zap = ZAPv2(proxies={"http": PROXY, "https": PROXY})
    for _ in range(120):
        try:
            zap.core.version; return p, zap
        except Exception:
            time.sleep(1)
    raise RuntimeError("ZAP no inició")

def esperar_pasivo(zap):
    while int(zap.pscan.records_to_scan) > 0:
        time.sleep(0.5)

def escanear(zap, cfg):
    app = subprocess.Popen([sys.executable, "app.py"], cwd=BASE, env=dict(os.environ, **CONFIGS[cfg]),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(2)
        zap.core.new_session(name=f"sr_{cfg}", overwrite=True)
        s = requests.Session(); s.trust_env = False; s.verify = False
        s.proxies = {"https": PROXY, "http": PROXY}
        clave, secreto, _, _ = USUARIOS_WEB["ope.curico"]
        token = re.search(r'name="csrf" value="([^"]+)"', s.get(URL + "/login").text).group(1)
        r = s.post(URL + "/login", data={"usuario": "ope.curico", "clave": clave, "csrf": token})
        token = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)
        r = s.post(URL + "/mfa", data={"codigo": pyotp.TOTP(secreto).now(), "csrf": token})
        assert r.url.endswith("/panel"), f"login fallido en {cfg}: {r.status_code}"
        for ruta in ("/panel", "/lotes?q=Cereza", "/orden/1", "/admin", "/adjuntos/nota.txt"):
            s.get(URL + ruta)
        esperar_pasivo(zap)
        pol = "sr_xss_sqli"
        if pol not in zap.ascan.scan_policy_names:
            zap.ascan.add_scan_policy(pol)
            zap.ascan.disable_all_scanners(scanpolicyname=pol)
            zap.ascan.enable_scanners("40012,40018", scanpolicyname=pol)
        sid = zap.ascan.scan(url=URL + "/lotes?q=Cereza", recurse=False, scanpolicyname=pol)
        while int(zap.ascan.status(sid)) < 100:
            time.sleep(2)
        esperar_pasivo(zap)
        alertas = zap.core.alerts(baseurl=URL)
        return alertas
    finally:
        app.terminate(); app.wait()

if __name__ == "__main__":
    p, zap = iniciar_zap()
    print("OWASP ZAP", zap.core.version)
    resumen = {}
    try:
        for cfg in CONFIGS:
            alertas = escanear(zap, cfg)
            c = collections.Counter((a["risk"], a["alert"]) for a in alertas)
            resumen[cfg] = {f"{r} · {n}": k for (r, n), k in sorted(c.items())}
    finally:
        zap.core.shutdown(); p.wait()
    orden = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}
    todas = sorted({k for v in resumen.values() for k in v}, key=lambda k: (orden.get(k.split(" · ")[0], 9), k))
    print(f"{'Alerta (riesgo · nombre)':<78} {'A':>4} {'B':>4} {'C':>4}")
    for k in todas:
        print(f"{k[:78]:<78} " + " ".join(f"{resumen[c].get(k, 0):>4}" for c in CONFIGS))
    for c in CONFIGS:
        tipos = {k for k in resumen[c] if not k.startswith("Informational")}
        print(f"Config {c}: {len(tipos)} tipos de alerta de riesgo alto, medio o bajo; "
              f"{sum(v for k, v in resumen[c].items() if not k.startswith('Informational'))} ocurrencias")
    with open(os.path.join(BASE, "resultados", "zap.json"), "w") as f:
        json.dump(resumen, f, ensure_ascii=False, indent=1)
