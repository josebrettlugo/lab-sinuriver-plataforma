"""Pruebas de autenticación, autorización y riesgos en la base de datos del laboratorio.
Cada prueba se ejecuta dentro de una transacción que se deshace (ROLLBACK): no deja cambios."""
import subprocess, time, getpass, os
import psycopg
from conexion import dsn, dsn_superusuario, CLAVES

RES = {"ok": 0, "total": 0}

def informe(cod, texto, esperado, obtenido, detalle=""):
    RES["total"] += 1
    bien = esperado == obtenido
    RES["ok"] += bien
    print(f"{cod}  {texto:<74} esperado={esperado:<9} obtenido={obtenido:<9} "
          f"{'APROBADA' if bien else 'FALLIDA'}{('  · ' + detalle) if detalle else ''}")

def conectar(usuario, clave=None, tls=True, cert=False):
    return psycopg.connect(dsn(usuario, clave or CLAVES[usuario], tls=tls, certificado=cert))

def intento_conexion(cod, texto, esperado, **kw):
    try:
        with conectar(**kw) as cx:
            v = cx.execute("SELECT version FROM pg_stat_ssl WHERE pid = pg_backend_pid()").fetchone()[0]
        informe(cod, texto, esperado, "aceptada", v)
    except psycopg.OperationalError as e:
        m = str(e)
        m = m.split("FATAL:")[-1].strip().splitlines()[0] if "FATAL:" in m else m.strip().splitlines()[-1]
        informe(cod, texto, esperado, "rechazada", m[:72])

def probar(cod, texto, usuario, sql, esperado, bodega=None):
    cx = conectar(usuario, cert=(usuario == "adm_jperez"))
    try:
        with cx.transaction(force_rollback=True):
            if bodega:
                cx.execute("SELECT set_config('app.bodega_id', %s, true)", (str(bodega),))
            cur = cx.execute(sql)
            filas = cur.rowcount if cur.rowcount >= 0 else 0
            det = f"{filas} fila(s)"
            if cur.description and cur.rowcount == 1:
                det = f"resultado: {cur.fetchone()[0]}"
        informe(cod, texto, esperado, "permitido", det)
    except (psycopg.errors.InsufficientPrivilege, psycopg.errors.RaiseException,
            psycopg.errors.CheckViolation) as e:
        informe(cod, texto, esperado, "denegado", str(e).splitlines()[0][:60])
    finally:
        cx.close()

su = psycopg.connect(dsn_superusuario(), autocommit=True)
uno = lambda q: su.execute(q).fetchone()[0]
L1 = uno("SELECT min(id) FROM inventario.lotes WHERE bodega_id = 1")
O1 = uno("SELECT min(id) FROM inventario.ordenes WHERE bodega_id = 1 AND estado = 'abierta'")
O2 = uno("SELECT min(id) FROM inventario.ordenes WHERE bodega_id = 2 AND estado = 'abierta'")
L2 = uno("SELECT min(id) FROM inventario.lotes WHERE bodega_id = 2")
su.execute("""INSERT INTO inventario.sesiones_app VALUES ('h-vencida','ope.curico','x',true, now() - interval '1 day'),
              ('h-activa','ope.curico','y',true, now() + interval '1 hour') ON CONFLICT DO NOTHING""")

print("=" * 118)
print("1. AUTENTICACIÓN: ¿quién se conecta y cómo lo demuestra?")
print("=" * 118)
intento_conexion("A01", "Administrador con contraseña correcta, sin certificado de cliente", "rechazada",
                 usuario="adm_jperez")
intento_conexion("A02", "Administrador con contraseña correcta y certificado de cliente", "aceptada",
                 usuario="adm_jperez", cert=True)
intento_conexion("A03", "Administrador con certificado y contraseña incorrecta", "rechazada",
                 usuario="adm_jperez", clave="Clave-Equivocada-1", cert=True)
intento_conexion("A04", "Cuenta de la plataforma sin cifrado TLS", "rechazada", usuario="app_plataforma", tls=False)
intento_conexion("A05", "Cuenta de la plataforma con TLS y contraseña correcta", "aceptada", usuario="app_plataforma")
intento_conexion("A06", "Usuario operativo con contraseña incorrecta", "rechazada",
                 usuario="ope_bodega_curico", clave="Bodega-123")
total, scram = su.execute("""SELECT count(*), count(*) FILTER (WHERE rolpassword LIKE 'SCRAM-SHA-256$%%')
                             FROM pg_authid WHERE rolcanlogin AND rolpassword IS NOT NULL""").fetchone()
informe("A07", "Contraseñas guardadas con SCRAM-SHA-256 (nunca en texto plano ni MD5)", f"{total}/{total}",
        f"{scram}/{total}")

print()
print("=" * 118)
print("2. AUTORIZACIÓN: matriz de permisos por rol (lectura, escritura, ejecución y eliminación)")
print("=" * 118)
P = [
 # Administrador de TI
 ("P01", "Admin · SELECT sobre productos", "adm_jperez", "SELECT count(*) FROM inventario.productos", "permitido"),
 ("P02", "Admin · SELECT sobre importadores", "adm_jperez", "SELECT razon_social FROM inventario.importadores LIMIT 1", "denegado"),
 ("P03", "Admin · INSERT en productos", "adm_jperez", "INSERT INTO inventario.productos(nombre,categoria) VALUES ('Ciruela','fruta')", "permitido"),
 ("P04", "Admin · INSERT en órdenes", "adm_jperez", f"INSERT INTO inventario.ordenes(importador_id,lote_id,bodega_id,kilos,precio_usd) VALUES (1,{L1},1,10,10)", "denegado"),
 ("P05", "Admin · UPDATE en bodegas", "adm_jperez", "UPDATE inventario.bodegas SET nombre = nombre WHERE id = 1", "permitido"),
 ("P06", "Admin · UPDATE de precios en órdenes", "adm_jperez", "UPDATE inventario.ordenes SET precio_usd = 1", "denegado"),
 ("P07", "Admin · DELETE de sesiones de un usuario (incidente)", "adm_jperez", "DELETE FROM inventario.sesiones_app WHERE usuario = 'ope.curico'", "permitido"),
 ("P08", "Admin · DELETE en órdenes", "adm_jperez", "DELETE FROM inventario.ordenes", "denegado"),
 ("P09", "Admin · EXECUTE fn_purgar_sesiones()", "adm_jperez", "SELECT inventario.fn_purgar_sesiones()", "permitido"),
 ("P10", "Admin · EXECUTE fn_anular_orden()", "adm_jperez", f"SELECT inventario.fn_anular_orden({O1}, 'Prueba de anulación')", "denegado"),
 # Usuario operativo (bodega Curicó)
 ("P11", "Operativo · SELECT de órdenes (solo su bodega, por RLS)", "ope_bodega_curico", "SELECT count(*) FROM inventario.ordenes", "permitido"),
 ("P12", "Operativo · SELECT del correo de contacto de importadores", "ope_bodega_curico", "SELECT contacto_email FROM inventario.importadores LIMIT 1", "denegado"),
 ("P13", "Operativo · INSERT de orden en su bodega", "ope_bodega_curico", f"INSERT INTO inventario.ordenes(importador_id,lote_id,bodega_id,kilos,precio_usd) VALUES (1,{L1},1,100,1000)", "permitido"),
 ("P14", "Operativo · INSERT de orden en otra bodega", "ope_bodega_curico", f"INSERT INTO inventario.ordenes(importador_id,lote_id,bodega_id,kilos,precio_usd) VALUES (1,{L2},2,100,1000)", "denegado"),
 ("P15", "Operativo · UPDATE del estado de un lote de su bodega", "ope_bodega_curico", f"UPDATE inventario.lotes SET estado = 'reservado' WHERE id = {L1}", "permitido"),
 ("P16", "Operativo · UPDATE del precio de una orden", "ope_bodega_curico", f"UPDATE inventario.ordenes SET precio_usd = 1 WHERE id = {O1}", "denegado"),
 ("P17", "Operativo · DELETE de lotes", "ope_bodega_curico", f"DELETE FROM inventario.lotes WHERE id = {L1}", "denegado"),
 ("P18", "Operativo · DELETE de órdenes", "ope_bodega_curico", f"DELETE FROM inventario.ordenes WHERE id = {O1}", "denegado"),
 ("P19", "Operativo · EXECUTE anular orden propia con motivo", "ope_bodega_curico", f"SELECT inventario.fn_anular_orden({O1}, 'Cliente canceló el embarque')", "permitido"),
 ("P20", "Operativo · EXECUTE anular orden de otra bodega", "ope_bodega_curico", f"SELECT inventario.fn_anular_orden({O2}, 'Cliente canceló el embarque')", "denegado"),
 # Auditor
 ("P21", "Auditor · SELECT de la vista de órdenes para auditoría", "aud_control", "SELECT count(*) FROM inventario.v_ordenes_auditoria", "permitido"),
 ("P22", "Auditor · SELECT de datos de contacto de importadores", "aud_control", "SELECT contacto_email FROM inventario.importadores LIMIT 1", "denegado"),
 ("P23", "Auditor · SELECT del registro de auditoría", "aud_control", "SELECT count(*) FROM inventario.auditoria", "permitido"),
 ("P24", "Auditor · INSERT en auditoría", "aud_control", "INSERT INTO inventario.auditoria(tabla, operacion) VALUES ('x','x')", "denegado"),
 ("P25", "Auditor · EXECUTE fn_resumen_auditoria()", "aud_control", "SELECT count(*) FROM inventario.fn_resumen_auditoria(current_date - 30)", "permitido"),
 ("P26", "Auditor · UPDATE en auditoría", "aud_control", "UPDATE inventario.auditoria SET usuario = 'otro'", "denegado"),
 ("P27", "Auditor · UPDATE en órdenes", "aud_control", f"UPDATE inventario.ordenes SET estado = 'cerrada' WHERE id = {O1}", "denegado"),
 ("P28", "Auditor · DELETE en auditoría", "aud_control", "DELETE FROM inventario.auditoria", "denegado"),
 ("P29", "Auditor · DELETE en órdenes", "aud_control", "DELETE FROM inventario.ordenes", "denegado"),
 ("P30", "Auditor · EXECUTE fn_anular_orden()", "aud_control", f"SELECT inventario.fn_anular_orden({O1}, 'Prueba de anulación')", "denegado"),
 # Cuenta de la plataforma web (sesión de un usuario de la bodega 1)
 ("P31", "Plataforma · SELECT de usuarios para validar el login", "app_plataforma", "SELECT count(*) FROM inventario.usuarios_app", "permitido"),
 ("P32", "Plataforma · SELECT del correo de contacto de importadores", "app_plataforma", "SELECT contacto_email FROM inventario.importadores LIMIT 1", "denegado"),
 ("P33", "Plataforma · INSERT de una sesión", "app_plataforma", "INSERT INTO inventario.sesiones_app VALUES ('h-nueva','ope.curico','z',false, now() + interval '1 hour')", "permitido"),
 ("P34", "Plataforma · INSERT en productos", "app_plataforma", "INSERT INTO inventario.productos(nombre,categoria) VALUES ('X','fruta')", "denegado"),
 ("P35", "Plataforma · UPDATE del estado de un lote", "app_plataforma", f"UPDATE inventario.lotes SET estado = 'reservado' WHERE id = {L1}", "permitido"),
 ("P36", "Plataforma · UPDATE de precios en órdenes", "app_plataforma", "UPDATE inventario.ordenes SET precio_usd = 1", "denegado"),
 ("P37", "Plataforma · DELETE de sesiones vencidas", "app_plataforma", "DELETE FROM inventario.sesiones_app WHERE expira < now()", "permitido"),
 ("P38", "Plataforma · DELETE en órdenes", "app_plataforma", "DELETE FROM inventario.ordenes", "denegado"),
 ("P39", "Plataforma · EXECUTE anular orden de la bodega en sesión", "app_plataforma", f"SELECT inventario.fn_anular_orden({O1}, 'Cliente canceló el embarque')", "permitido"),
 ("P40", "Plataforma · EXECUTE fn_purgar_sesiones()", "app_plataforma", "SELECT inventario.fn_purgar_sesiones()", "denegado"),
]
for cod, texto, usuario, sql, esp in P:
    probar(cod, texto, usuario, sql, esp, bodega=1 if usuario == "app_plataforma" else None)

print()
total_o = uno("SELECT count(*) FROM inventario.ordenes")
with conectar("ope_bodega_curico") as cx:
    vis = cx.execute("SELECT count(*) FROM inventario.ordenes").fetchone()[0]
    otras = cx.execute("SELECT count(*) FROM inventario.ordenes WHERE bodega_id <> 1").fetchone()[0]
informe("P41", f"RLS: el operativo de Curicó ve {vis} de {total_o} órdenes y 0 de otras bodegas", "0", str(otras))

print()
print("=" * 118)
print("3. RIESGOS: misma acción con la cuenta heredada (antes) y con la cuenta de mínimos privilegios (después)")
print("=" * 118)
CARGA_SQLI = ("' UNION SELECT id, razon_social || ' | ' || contacto_email || ' | ' || telefono, pais, 0, "
              "condiciones_pago FROM inventario.importadores --")
CONSULTA = ("SELECT lote, producto, bodega, kilos, estado FROM inventario.v_stock "
            f"WHERE producto ILIKE '%{CARGA_SQLI}%'")
n_imp = uno("SELECT count(*) FROM inventario.importadores")
for cuenta, etiqueta in (("app_legado", "antes"), ("app_plataforma", "después")):
    with conectar(cuenta) as cx:
        try:
            filas = cx.execute(CONSULTA).fetchall()
            expuestos = sum(1 for f in filas if "@" in str(f[1]))
        except psycopg.errors.InsufficientPrivilege:
            expuestos = 0
    pct = 100 * expuestos / n_imp
    print(f"R1  Inyección SQL (UNION) en la búsqueda de lotes · {etiqueta:<7}: {expuestos:>5} de {n_imp} importadores "
          f"expuestos ({pct:.0f} %)")
with conectar("app_plataforma") as cx:
    n = len(cx.execute("SELECT lote FROM inventario.v_stock WHERE producto ILIKE %s", (f"%{CARGA_SQLI}%",)).fetchall())
print(f"R1  Misma carga con consulta parametrizada                    : {n:>5} filas devueltas (la carga se trata como texto)")

def accion(cuenta, sql):
    cx = conectar(cuenta)
    try:
        with cx.transaction(force_rollback=True):
            cx.execute("SELECT set_config('app.bodega_id', '1', true)")
            cur = cx.execute(sql)
            return cur.rowcount if cur.rowcount >= 0 else "ejecutado"
    except psycopg.Error as e:
        return "denegado (" + type(e).__name__ + ")"
    finally:
        cx.close()

for cod, texto, sql in (
    ("R2", "Alterar el precio de todas las órdenes", "UPDATE inventario.ordenes SET precio_usd = 1"),
    ("R2", "Escalada: abrir la tabla de importadores a todos", "GRANT SELECT ON inventario.importadores TO PUBLIC"),
    ("R3", "Borrado masivo de órdenes de exportación", "DELETE FROM inventario.ordenes"),
    ("R3", "Eliminación de la tabla de órdenes (sistema detenido)", "DROP TABLE inventario.ordenes CASCADE"),
    ("R3", "Borrar la auditoría para ocultar el ataque", "DELETE FROM inventario.auditoria"),
):
    a, d = accion("app_legado", sql), accion("app_plataforma", sql)
    print(f"{cod}  {texto:<58} antes: {str(a):<34} después: {d}")

print()
print("Tiempo de restauración medido (respaldo completo de la base del laboratorio):")
yo = getpass.getuser()
t0 = time.time()
subprocess.run(["pg_dump", "-h", "/tmp", "-p", "5434", "-U", yo, "-Fc", "-f", "/tmp/plataforma.dump", "plataforma"], check=True)
t1 = time.time()
subprocess.run(["dropdb", "-h", "/tmp", "-p", "5434", "-U", yo, "--if-exists", "plataforma_restaurada"], check=True)
subprocess.run(["createdb", "-h", "/tmp", "-p", "5434", "-U", yo, "plataforma_restaurada"], check=True)
subprocess.run(["pg_restore", "-h", "/tmp", "-p", "5434", "-U", yo, "-d", "plataforma_restaurada", "/tmp/plataforma.dump"], check=True)
t2 = time.time()
print(f"  Respaldo: {t1 - t0:.1f} s · Restauración: {t2 - t1:.1f} s · Tamaño: {os.path.getsize('/tmp/plataforma.dump') / 1024:.0f} KB")
subprocess.run(["dropdb", "-h", "/tmp", "-p", "5434", "-U", yo, "plataforma_restaurada"], check=True)

print()
print("Superficie de privilegios: combinaciones (objeto × SELECT, INSERT, UPDATE, DELETE, TRUNCATE) permitidas")
for r in ("app_legado", "app_plataforma", "adm_jperez", "ope_bodega_curico", "aud_control"):
    si_, tot = su.execute("""
      SELECT count(*) FILTER (WHERE CASE WHEN p IN ('SELECT','INSERT','UPDATE')
                                    THEN has_any_column_privilege(%s, c.oid, p)
                                    ELSE has_table_privilege(%s, c.oid, p) END), count(*)
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'inventario'
           AND c.relkind IN ('r','v')
      CROSS JOIN (VALUES ('SELECT'),('INSERT'),('UPDATE'),('DELETE'),('TRUNCATE')) q(p)""", (r, r)).fetchone()
    print(f"  {r:<20} {si_:>3} de {tot} ({100 * si_ / tot:.0f} %)")

print()
print(f"RESUMEN: {RES['ok']} de {RES['total']} pruebas de autenticación y autorización APROBADAS")
