"""Datos de conexión del laboratorio (PostgreSQL local con TLS en el puerto 5434)."""
import os
BASE = os.path.dirname(os.path.abspath(__file__))
CFG = os.path.join(BASE, "config")

def dsn(usuario, clave, tls=True, certificado=False):
    partes = [f"host=127.0.0.1 port=5434 dbname=plataforma user={usuario} password={clave}",
              f"sslmode={'verify-full' if tls else 'disable'}"]
    if tls:
        partes.append(f"sslrootcert={CFG}/ca.crt")
    if certificado:
        partes.append(f"sslcert={CFG}/{usuario}.crt sslkey={CFG}/{usuario}.key")
    return " ".join(partes)

def dsn_superusuario():
    import getpass
    return f"host=/tmp port=5434 dbname=plataforma user={getpass.getuser()}"

CLAVES = {
    "adm_jperez": "Lab-Adm-2026!x", "ope_bodega_curico": "Lab-Ope1-2026!",
    "ope_bodega_rancagua": "Lab-Ope2-2026!", "aud_control": "Lab-Aud-2026!x",
    "app_plataforma": "Lab-App-2026!x", "app_legado": "Lab-Legado-2026!",
}
# Usuarios de la plataforma web: (clave, secreto TOTP de laboratorio, nivel, bodega)
USUARIOS_WEB = {
    "admin.ti":     ("Admin-Plataforma-2026", "KNUW45KSNF3GK4RNIFSG22LOKRES2MRQ", "administrativo", None),
    "ope.curico":   ("Bodega-Curico-2026",    "KNUW45KSNF3GK4RNJ5YGKQ3VOJUWG3ZN", "operativo", 1),
    "ope.rancagua": ("Bodega-Rancagua-2026",  "KNUW45KSNF3GK4RNJ5YGKUTBNZRWCZ3V", "operativo", 2),
}
