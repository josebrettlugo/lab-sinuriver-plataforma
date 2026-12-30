"""Pruebas en un navegador real (Chromium, mediante Playwright) contra tres configuraciones:
  A  situación inicial: sin encabezados y con código vulnerable
  B  solo encabezados HTTP y cookie protegida (el código sigue vulnerable)
  C  encabezados + código seguro (consultas parametrizadas, escape, CSRF, permisos)
La configuración B0 (B sin CSP) solo se usa para aislar el efecto de X-Content-Type-Options."""
import os, sys, ssl, time, json, subprocess, urllib.request, urllib.parse, http.server, threading, functools
import pyotp, psycopg
from playwright.sync_api import sync_playwright
from conexion import dsn_superusuario, USUARIOS_WEB, BASE

URL = "https://localhost:8443"
ATACANTE = "http://127.0.0.1:9000"
CONFIGS = {"A": {"SR_ENCABEZADOS": "0", "SR_CODIGO_SEGURO": "0"},
           "B": {"SR_ENCABEZADOS": "1", "SR_CODIGO_SEGURO": "0"},
           "C": {"SR_ENCABEZADOS": "1", "SR_CODIGO_SEGURO": "1"},
           "B0": {"SR_ENCABEZADOS": "1", "SR_CODIGO_SEGURO": "0", "SR_CSP": "0"}}
XSS = [  # (nombre, carga) · cada carga intenta ejecutar window.__xss = 1
    ("Etiqueta script", "<script>window.__xss=1</script>"),
    ("img onerror", "<img src=x onerror=\"window.__xss=1\">"),
    ("svg onload", "<svg onload=\"window.__xss=1\"></svg>"),
    ("details ontoggle", "<details open ontoggle=\"window.__xss=1\"></details>"),
    ("input autofocus", "<input autofocus onfocus=\"window.__xss=1\">"),
    ("iframe srcdoc", "<iframe srcdoc=\"<script>parent.__xss=1</script>\"></iframe>"),
    ("script con data:", "<script src=\"data:text/javascript,window.__xss=1\"></script>"),
    ("video source", "<video><source onerror=\"window.__xss=1\"></video>"),
    ("eval ofuscado", "<img src=x onerror=\"eval(atob(`d2luZG93Ll9feHNzPTE=`))\">"),
    ("enlace javascript:", "<a id=xl href=\"javascript:window.__xss=1\">ver</a>"),
]
RUTAS = ["/login", "/panel", "/lotes?q=Cereza", "/orden/1", "/admin"]
SQLI = ("' UNION SELECT id, razon_social || ' | ' || contacto_email, pais, 0, condiciones_pago "
        "FROM inventario.importadores --")
CHROME = os.environ.get("SR_CHROME")          # opcional: ruta a Google Chrome
ctx_ssl = ssl.create_default_context(); ctx_ssl.check_hostname = False; ctx_ssl.verify_mode = ssl.CERT_NONE

def esperar_app():
    for _ in range(60):
        try:
            urllib.request.urlopen(URL + "/login", context=ctx_ssl, timeout=1); return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("la plataforma no inició")

def servidor_atacante():
    class Silencioso(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass
    h = functools.partial(Silencioso, directory=os.path.join(BASE, "atacante"))
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 9000), h)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s

def bd():
    return psycopg.connect(dsn_superusuario(), autocommit=True)

def login(page, usuario):
    clave, secreto, _, _ = USUARIOS_WEB[usuario]
    page.goto(URL + "/login"); page.fill("input[name=usuario]", usuario); page.fill("input[name=clave]", clave)
    page.click("button"); page.wait_for_url("**/mfa")
    page.fill("input[name=codigo]", pyotp.TOTP(secreto).now()); page.click("button"); page.wait_for_url("**/panel")

def nombre_cookie(ctx):
    return next((c for c in ctx.cookies() if c["name"] in ("sid", "__Host-sid")), None)

def probar_config(pw, cfg):
    env = dict(os.environ, **CONFIGS[cfg])
    app = subprocess.Popen([sys.executable, "app.py"], cwd=BASE, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        esperar_app()
        args = ["--no-sandbox"] if os.environ.get("SR_SIN_SANDBOX") else []
        nav = pw.chromium.launch(executable_path=CHROME, args=args) if CHROME else pw.chromium.launch(args=args)
        ctx = nav.new_context(ignore_https_errors=True)
        page = ctx.new_page()
        respuestas = []
        page.on("response", lambda r: respuestas.append(r) if r.url.startswith(URL) else None)
        r = {}
        # Fijación de sesión: el atacante deja plantada una cookie antes del login
        ck = "sid" if cfg == "A" else "__Host-sid"
        ctx.add_cookies([{"name": ck, "value": "valor-plantado-por-atacante", "url": URL + "/"}])
        login(page, "ope.curico")
        r["fijacion"] = nombre_cookie(ctx)["value"] == "valor-plantado-por-atacante"
        # XSS reflejado: cuántas cargas se ejecutan
        ejec = []
        for nombre, carga in XSS:
            page.goto(URL + "/lotes?q=" + urllib.parse.quote(carga))
            if "javascript:" in carga and page.locator("#xl").count():
                try: page.click("#xl", timeout=1500)
                except Exception: pass
            page.wait_for_timeout(250)
            if page.evaluate("window.__xss === 1"):
                ejec.append(nombre)
        r["xss"] = ejec
        # Robo de la cookie de sesión mediante una carga XSS
        page.goto(URL + "/lotes?q=" + urllib.parse.quote("<img src=x onerror=\"window.__robo=document.cookie\">"))
        page.wait_for_timeout(250)
        robo = page.evaluate("window.__robo || ''")
        r["robo_xss"] = "sid=" in robo
        # Aislamiento de HttpOnly: aunque un script llegara a ejecutarse, ¿ve la cookie?
        r["cookie_visible_js"] = "sid=" in page.evaluate("document.cookie")
        # X-Content-Type-Options: archivo de texto subido, cargado como script
        page.goto(URL + "/lotes?q=" + urllib.parse.quote("<script src=\"/adjuntos/nota.txt\"></script>"))
        page.wait_for_timeout(300)
        r["nosniff_ejecutado"] = page.evaluate("window.__nosniff === 'ejecutado'")
        # Inyección SQL desde el navegador
        page.goto(URL + "/lotes?q=" + urllib.parse.quote(SQLI))
        r["sqli_expuestos"] = page.locator("td", has_text="@importador-lab.example").count()
        # Acceso a una orden de otra bodega (control de acceso roto)
        with bd() as cx:
            ajena = cx.execute("SELECT min(id) FROM inventario.ordenes WHERE bodega_id = 2").fetchone()[0]
            lote1 = cx.execute("SELECT min(id) FROM inventario.lotes WHERE bodega_id = 1").fetchone()[0]
        resp = page.goto(f"{URL}/orden/{ajena}")
        r["orden_ajena"] = resp.status
        r["admin_por_operativo"] = page.goto(URL + "/admin").status
        # Clickjacking: la plataforma dentro de una página del atacante
        enmarcadas = 0
        trampa = ctx.new_page()
        for ruta in RUTAS:
            trampa.goto(ATACANTE + "/trampa.html?ruta=" + urllib.parse.quote(ruta))
            trampa.wait_for_timeout(700)
            if any(f.url.startswith(URL) for f in trampa.frames[1:]):
                enmarcadas += 1
        r["clickjacking"] = enmarcadas
        # CSRF: la página del atacante envía una orden falsa con la sesión de la víctima
        with open(os.path.join(BASE, "atacante", "csrf.html")) as f:
            html = f.read().replace("__LOTE__", str(lote1))
        with open(os.path.join(BASE, "atacante", "csrf_lote.html"), "w") as f:
            f.write(html)
        with bd() as cx:
            antes = cx.execute("SELECT count(*) FROM inventario.ordenes WHERE precio_usd = 1").fetchone()[0]
        trampa.goto(ATACANTE + "/csrf_lote.html"); trampa.wait_for_timeout(1200)
        with bd() as cx:
            despues = cx.execute("SELECT count(*) FROM inventario.ordenes WHERE precio_usd = 1").fetchone()[0]
            cx.execute("DELETE FROM inventario.ordenes WHERE precio_usd = 1")
        r["csrf_orden_creada"] = despues > antes
        # Presencia de encabezados en todas las respuestas de la plataforma
        claves = ["content-security-policy", "strict-transport-security", "x-frame-options",
                  "x-content-type-options", "referrer-policy", "permissions-policy"]
        html_resp = [x for x in respuestas if "text/html" in (x.headers.get("content-type") or "")]
        r["respuestas"] = len(html_resp)
        r["encabezados"] = {k: sum(1 for x in html_resp if k in x.headers) for k in claves}
        nav.close()
        return r
    finally:
        app.terminate(); app.wait()
        with bd() as cx:
            cx.execute("DELETE FROM inventario.sesiones_app")

def si(v):
    return "SÍ" if v else "no"

if __name__ == "__main__":
    srv = servidor_atacante()
    res = {}
    with sync_playwright() as pw:
        for cfg in ("A", "B", "C", "B0"):
            res[cfg] = probar_config(pw, cfg)
    srv.shutdown()
    A, B, C, B0 = res["A"], res["B"], res["C"], res["B0"]
    n = len(XSS)
    print("=" * 112)
    print("PRUEBAS EN NAVEGADOR · A = inicial · B = solo encabezados · C = encabezados + código seguro")
    print("=" * 112)
    filas = [
        ("N01", f"XSS reflejado: cargas ejecutadas (de {n})", len(A["xss"]), len(B["xss"]), len(C["xss"])),
        ("N02", "Robo de la cookie de sesión con una carga XSS", si(A["robo_xss"]), si(B["robo_xss"]), si(C["robo_xss"])),
        ("N03", "Cookie de sesión legible por JavaScript (HttpOnly)", si(A["cookie_visible_js"]), si(B["cookie_visible_js"]), si(C["cookie_visible_js"])),
        ("N04", f"Clickjacking: páginas mostradas dentro del sitio atacante (de {len(RUTAS)})", A["clickjacking"], B["clickjacking"], C["clickjacking"]),
        ("N05", "CSRF: orden falsa creada desde el sitio atacante", si(A["csrf_orden_creada"]), si(B["csrf_orden_creada"]), si(C["csrf_orden_creada"])),
        ("N06", "Fijación de sesión: se conserva el ID plantado tras el login", si(A["fijacion"]), si(B["fijacion"]), si(C["fijacion"])),
        ("N07", "Archivo de texto ejecutado como script", si(A["nosniff_ejecutado"]), si(B["nosniff_ejecutado"]), si(C["nosniff_ejecutado"])),
        ("N08", "Inyección SQL: correos de importadores mostrados", A["sqli_expuestos"], B["sqli_expuestos"], C["sqli_expuestos"]),
        ("N09", "Operativo de Curicó abre una orden de Rancagua (HTTP)", A["orden_ajena"], B["orden_ajena"], C["orden_ajena"]),
        ("N10", "Operativo abre la página de administración (HTTP)", A["admin_por_operativo"], B["admin_por_operativo"], C["admin_por_operativo"]),
    ]
    print(f"{'Prueba':<6} {'Descripción':<70} {'A':>6} {'B':>6} {'C':>6}")
    for f in filas:
        print(f"{f[0]:<6} {f[1]:<70} {str(f[2]):>6} {str(f[3]):>6} {str(f[4]):>6}")
    print()
    print("Detalle XSS ejecutado en A:", ", ".join(A["xss"]) or "ninguno")
    print("Detalle XSS ejecutado en B:", ", ".join(B["xss"]) or "ninguno")
    print("Detalle XSS ejecutado en C:", ", ".join(C["xss"]) or "ninguno")
    print()
    print("Aislamiento de X-Content-Type-Options (B0 = B sin CSP, para que solo actúe nosniff):")
    print(f"  Archivo de texto ejecutado como script en B0: {si(B0['nosniff_ejecutado'])}"
          f"  · cargas XSS ejecutadas en B0: {len(B0['xss'])} de {n} (sin CSP el XSS vuelve a funcionar)")
    print()
    for cfg in ("A", "B", "C"):
        e = res[cfg]["encabezados"]
        print(f"Encabezados presentes en {cfg} ({res[cfg]['respuestas']} respuestas HTML): " +
              ", ".join(f"{k}={v}" for k, v in e.items()))
    with open(os.path.join(BASE, "resultados", "navegador.json"), "w") as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
