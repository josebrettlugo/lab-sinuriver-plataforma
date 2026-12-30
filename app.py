"""Plataforma interna de Sinu River (laboratorio académico).

Dos interruptores permiten medir cada capa por separado:
  SR_ENCABEZADOS=1     encabezados HTTP de seguridad y cookie protegida
  SR_CODIGO_SEGURO=1   consultas parametrizadas, escape de salida, token CSRF,
                       control de acceso por bodega y cuenta de BD con permisos mínimos
Con ambos en 0 la plataforma reproduce la situación descrita en el caso.
"""
import os, secrets, hashlib, hmac, html
from datetime import datetime, timedelta, timezone
import psycopg, pyotp
from flask import Flask, request, abort, g, redirect, make_response
from werkzeug.serving import WSGIRequestHandler
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from conexion import dsn, CLAVES, CFG

ENCABEZADOS = os.environ.get("SR_ENCABEZADOS", "1") == "1"
CODIGO_SEGURO = os.environ.get("SR_CODIGO_SEGURO", "1") == "1"
CSP = os.environ.get("SR_CSP", "1") == "1"         # solo para aislar el efecto de nosniff en las pruebas
ORIGEN = os.environ.get("SR_ORIGEN", "https://localhost:8443")
CUENTA_BD = "app_plataforma" if CODIGO_SEGURO else "app_legado"
DSN = dsn(CUENTA_BD, CLAVES[CUENTA_BD])
COOKIE = "__Host-sid" if ENCABEZADOS else "sid"
DURACION = {"administrativo": 15, "operativo": 60}      # minutos de sesión por nivel
ph = PasswordHasher()
app = Flask(__name__)

PAGINA = """<!doctype html><html lang="es"><head><meta charset="utf-8"><title>Sinu River · {t}</title>
<style nonce="{n}">body{{font-family:Arial;max-width:760px;margin:40px auto;color:#0B2E5C}}
table{{border-collapse:collapse}}td,th{{border:1px solid #ccc;padding:4px 8px}}</style></head>
<body><h2>Plataforma Sinu River · {t}</h2>{c}</body></html>"""

def pagina(titulo, cuerpo):
    return PAGINA.format(t=titulo, n=g.nonce, c=cuerpo)

def esc(x):                                   # escape de salida (solo en modo seguro)
    return html.escape(str(x)) if CODIGO_SEGURO else str(x)

def bd():
    return psycopg.connect(DSN, autocommit=True)

# ---------------------------------------------------------------- encabezados HTTP
@app.after_request
def encabezados(resp):
    if ENCABEZADOS:
        n = g.get("nonce", "")
        if CSP:
            resp.headers["Content-Security-Policy"] = (
                f"default-src 'self'; script-src 'nonce-{n}' 'strict-dynamic'; style-src 'self' 'nonce-{n}'; "
                "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["Cache-Control"] = "no-store"
    return resp

def poner_cookie(resp, sid):
    if ENCABEZADOS:
        resp.set_cookie(COOKIE, sid, secure=True, httponly=True, samesite="Strict", path="/")
    else:
        resp.set_cookie(COOKIE, sid, path="/")
    return resp

# ---------------------------------------------------------------- sesión
def h(sid):
    return hashlib.sha256(sid.encode()).hexdigest()

@app.before_request
def cargar_sesion():
    g.nonce = secrets.token_urlsafe(16)
    g.sid = request.cookies.get(COOKIE)
    g.s = None
    if g.sid:
        with bd() as cx:
            f = cx.execute("""SELECT s.usuario, s.csrf, s.mfa_ok, s.expira, u.nivel, u.bodega_id
                              FROM inventario.sesiones_app s JOIN inventario.usuarios_app u USING (usuario)
                              WHERE s.sid_hash = %s""", (h(g.sid),)).fetchone()
        if f and f[3] > datetime.now(timezone.utc):
            g.s = dict(zip(("usuario", "csrf", "mfa_ok", "expira", "nivel", "bodega"), f))

def crear_sesion(usuario, nivel):
    sid = secrets.token_urlsafe(32) if (CODIGO_SEGURO or not g.sid) else g.sid   # sin rotación: fijación
    expira = datetime.now(timezone.utc) + timedelta(minutes=DURACION[nivel])
    with bd() as cx:
        if g.sid:
            cx.execute("DELETE FROM inventario.sesiones_app WHERE sid_hash = %s", (h(g.sid),))
        cx.execute("INSERT INTO inventario.sesiones_app VALUES (%s, %s, %s, false, %s)",
                   (h(sid), usuario, secrets.token_urlsafe(32), expira))
    return sid

def exigir(nivel=None):
    if not g.s or not g.s["mfa_ok"]:
        abort(401, "Debe iniciar sesión con contraseña y código MFA")
    if CODIGO_SEGURO and nivel and g.s["nivel"] != nivel:
        abort(403, "Su nivel de permisos no permite esta acción")

def verificar_csrf():
    if not CODIGO_SEGURO:
        return
    origen = request.headers.get("Origin")
    if origen is not None and origen != ORIGEN:
        abort(403, "CSRF: origen no permitido")
    if not g.s or not hmac.compare_digest(request.form.get("csrf", ""), g.s["csrf"]):
        abort(403, "CSRF: token ausente o inválido")

# ---------------------------------------------------------------- autenticación
@app.get("/")
def inicio():
    return redirect("/login")

@app.get("/login")
def form_login():
    token = secrets.token_urlsafe(32)                # token anti-CSRF previo al login (doble envío)
    resp = make_response(pagina("Iniciar sesión", '<form method="post" action="/login">'
        '<p>Usuario <input name="usuario" autocomplete="username"></p>'
        '<p>Contraseña <input name="clave" type="password" autocomplete="current-password"></p>'
        f'<input type="hidden" name="csrf" value="{token}"><button>Continuar</button></form>'))
    if CODIGO_SEGURO:
        resp.set_cookie("__Host-prelogin", token, secure=True, httponly=True, samesite="Strict", path="/")
    return resp

@app.post("/login")
def login():
    if CODIGO_SEGURO:
        origen = request.headers.get("Origin")
        if (origen is not None and origen != ORIGEN) or not hmac.compare_digest(
                request.form.get("csrf", ""), request.cookies.get("__Host-prelogin", "")):
            abort(403, "CSRF: token de inicio de sesión inválido")
    usuario, clave = request.form.get("usuario", ""), request.form.get("clave", "")
    with bd() as cx:
        f = cx.execute("SELECT clave_hash, nivel FROM inventario.usuarios_app WHERE usuario = %s",
                       (usuario,)).fetchone()
    try:
        if not f:
            raise VerifyMismatchError
        ph.verify(f[0], clave)                       # mecanismo 1: contraseña (Argon2id)
    except VerifyMismatchError:
        abort(401, "Credenciales inválidas")
    return poner_cookie(make_response(redirect("/mfa")), crear_sesion(usuario, f[1]))

@app.get("/mfa")
def form_mfa():
    if not g.s:
        return redirect("/login")
    return pagina("Segundo factor", '<form method="post" action="/mfa"><p>Código de 6 dígitos '
                  '<input name="codigo" inputmode="numeric" autocomplete="one-time-code"></p>'
                  f'<input type="hidden" name="csrf" value="{g.s["csrf"]}"><button>Verificar</button></form>')

@app.post("/mfa")
def mfa():
    if not g.s:
        abort(401)
    verificar_csrf()
    with bd() as cx:
        secreto = cx.execute("SELECT totp_secreto FROM inventario.usuarios_app WHERE usuario = %s",
                             (g.s["usuario"],)).fetchone()[0]
        if not pyotp.TOTP(secreto).verify(request.form.get("codigo", ""), valid_window=1):  # mecanismo 2
            abort(401, "Código MFA inválido")
        cx.execute("UPDATE inventario.sesiones_app SET mfa_ok = true WHERE sid_hash = %s", (h(g.sid),))
    return redirect("/panel")

@app.get("/logout")
def logout():
    if g.sid:
        with bd() as cx:
            cx.execute("DELETE FROM inventario.sesiones_app WHERE sid_hash = %s", (h(g.sid),))
    resp = make_response(redirect("/login"))
    resp.delete_cookie(COOKIE, path="/", secure=ENCABEZADOS)
    return resp

# ---------------------------------------------------------------- funciones de negocio
@app.get("/panel")
def panel():
    exigir()
    return pagina("Panel", f'<p>Usuario: {esc(g.s["usuario"])} · nivel {g.s["nivel"]}</p>'
                  '<p><a href="/lotes?q=Cereza">Buscar lotes</a> · <a href="/admin">Administración</a></p>'
                  f'<form method="post" action="/orden"><input type="hidden" name="csrf" value="{g.s["csrf"]}">'
                  '<p>Lote <input name="lote"> Importador <input name="importador"></p>'
                  '<p>Kilos <input name="kilos"> Precio USD <input name="precio"></p><button>Crear orden</button></form>')

@app.get("/lotes")
def lotes():
    exigir()
    q = request.args.get("q", "")
    with bd() as cx:
        if CODIGO_SEGURO:                           # consulta parametrizada y filtrada por bodega
            filas = cx.execute("""SELECT lote, producto, bodega, kilos, estado FROM inventario.v_stock
                                  WHERE producto ILIKE %s AND (%s::smallint IS NULL OR bodega_id = %s)
                                  ORDER BY lote LIMIT 50""",
                               (f"%{q}%", g.s["bodega"], g.s["bodega"])).fetchall()
        else:                                       # VULNERABLE: texto del usuario pegado en el SQL
            filas = cx.execute("SELECT lote, producto, bodega, kilos, estado FROM inventario.v_stock "
                               f"WHERE producto ILIKE '%{q}%' ORDER BY lote").fetchall()
    tabla = "".join(f"<tr>{''.join(f'<td>{esc(c)}</td>' for c in f)}</tr>" for f in filas)
    return pagina("Lotes", f"<p>Resultados para: {esc(q)}</p><p id='total'>{len(filas)} filas</p>"
                  f"<table><tr><th>Lote</th><th>Producto</th><th>Bodega</th><th>Kilos</th><th>Estado</th></tr>{tabla}</table>")

@app.get("/orden/<int:oid>")
def ver_orden(oid):
    exigir("operativo")
    with bd() as cx:
        if CODIGO_SEGURO:
            cx.execute("SELECT set_config('app.bodega_id', %s, false)", (str(g.s["bodega"]),))
            f = cx.execute("""SELECT o.id, i.razon_social, i.pais, o.kilos, o.precio_usd, o.estado
                              FROM inventario.ordenes o JOIN inventario.importadores i ON i.id = o.importador_id
                              WHERE o.id = %s""", (oid,)).fetchone()
        else:                                       # VULNERABLE: no revisa a quién pertenece la orden
            f = cx.execute("""SELECT o.id, i.razon_social || ' · ' || i.contacto_email, i.pais, o.kilos,
                              o.precio_usd, o.estado FROM inventario.ordenes o
                              JOIN inventario.importadores i ON i.id = o.importador_id WHERE o.id = %s""",
                           (oid,)).fetchone()
    if not f:
        abort(404)
    return pagina(f"Orden {oid}", "<table>" + "".join(
        f"<tr><th>{k}</th><td>{esc(v)}</td></tr>" for k, v in zip(
            ("Orden", "Importador", "País", "Kilos", "Precio USD", "Estado"), f)) + "</table>")

@app.post("/orden")
def crear_orden():
    exigir("operativo")
    verificar_csrf()
    with bd() as cx:
        if CODIGO_SEGURO:
            cx.execute("SELECT set_config('app.bodega_id', %s, false)", (str(g.s["bodega"]),))
        oid = cx.execute("""INSERT INTO inventario.ordenes(importador_id, lote_id, bodega_id, kilos, precio_usd)
                            SELECT %s, id, bodega_id, %s, %s FROM inventario.lotes WHERE id = %s
                            RETURNING id""", (int(request.form["importador"]), request.form["kilos"],
                                              request.form["precio"], int(request.form["lote"]))).fetchone()
    if not oid:
        abort(404, "Lote inexistente o de otra bodega")
    return pagina("Orden creada", f"<p id='orden'>Orden {oid[0]} registrada.</p>")

@app.get("/admin")
def admin():
    exigir("administrativo")
    with bd() as cx:
        n = cx.execute("SELECT count(*) FROM inventario.productos").fetchone()[0]
    return pagina("Administración", f"<p>Productos en catálogo: {n}</p>")

@app.get("/adjuntos/nota.txt")
def adjunto():                                      # archivo subido por un usuario (texto plano)
    exigir()
    return "window.__nosniff = 'ejecutado';", 200, {"Content-Type": "text/plain; charset=utf-8"}

class Manejador(WSGIRequestHandler):
    def version_string(self):                       # encabezado Server sin software ni versión
        return "Sinu River" if ENCABEZADOS else super().version_string()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8443, ssl_context=(f"{CFG}/web.crt", f"{CFG}/web.key"),
            threaded=True, request_handler=Manejador)
