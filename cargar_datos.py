"""Carga datos ficticios: 3 bodegas, 12 productos, 1.200 importadores, 6.000 lotes y 3.650 órdenes."""
import random, psycopg
from argon2 import PasswordHasher
from conexion import dsn_superusuario, USUARIOS_WEB

random.seed(2026)
ph = PasswordHasher()
PAISES = ["China", "Estados Unidos", "Corea del Sur", "Japón", "Países Bajos", "Reino Unido", "Brasil",
          "México", "India", "Alemania", "Canadá", "Taiwán", "Perú", "Colombia", "España", "Italia",
          "Emiratos Árabes", "Vietnam"]
PRODUCTOS = [("Cereza Lapins", "fruta"), ("Cereza Santina", "fruta"), ("Uva Crimson", "fruta"),
             ("Uva Red Globe", "fruta"), ("Manzana Gala", "fruta"), ("Manzana Fuji", "fruta"),
             ("Pera Packham", "fruta"), ("Kiwi Hayward", "fruta"), ("Arándano Duke", "fruta"),
             ("Vino Carménère", "vino"), ("Vino Cabernet Sauvignon", "vino"), ("Vino Sauvignon Blanc", "vino")]

with psycopg.connect(dsn_superusuario()) as cx, cx.cursor() as cur:
    cur.execute("SET search_path = inventario")
    cur.executemany("INSERT INTO bodegas VALUES (%s, %s, %s)",
                    [(1, "Bodega Curicó", "Curicó"), (2, "Bodega Rancagua", "Rancagua"), (3, "Bodega San Antonio", "San Antonio")])
    cur.execute("INSERT INTO usuarios_bodega VALUES ('ope_bodega_curico', 1), ('ope_bodega_rancagua', 2)")
    cur.executemany("INSERT INTO productos(nombre, categoria) VALUES (%s, %s)", PRODUCTOS)
    cur.executemany("INSERT INTO importadores(razon_social, pais, contacto_email, telefono, condiciones_pago) VALUES (%s,%s,%s,%s,%s)",
        [(f"Importadora {i:04d}", random.choice(PAISES), f"contacto{i:04d}@importador-lab.example",
          f"+00 {random.randint(100,999)} {random.randint(1000000,9999999)}",
          random.choice(["30 días", "60 días", "Carta de crédito", "90 días con anticipo 20 %"])) for i in range(1, 1201)])
    cur.executemany("INSERT INTO lotes(producto_id, bodega_id, kilos, estado) VALUES (%s,%s,%s,%s)",
        [(random.randint(1, 12), random.choice([1, 2, 3]), round(random.uniform(400, 9000), 1),
          random.choice(["disponible"] * 6 + ["reservado", "despachado", "merma"])) for _ in range(6000)])
    filas = []
    for _ in range(3650):
        lote = random.randint(1, 6000)
        filas.append((random.randint(1, 1200), lote, round(random.uniform(500, 20000), 1),
                      round(random.uniform(8000, 120000), 2), random.choice(["abierta"] * 2 + ["cerrada"] * 7 + ["anulada"])))
    cur.executemany("""INSERT INTO ordenes(importador_id, lote_id, bodega_id, kilos, precio_usd, estado, creado_por)
                       SELECT %s, %s, bodega_id, %s, %s, %s, 'carga_inicial' FROM lotes WHERE id = %s""",
                    [(f[0], f[1], f[2], f[3], f[4], f[1]) for f in filas])
    for usuario, (clave, secreto, nivel, bodega) in USUARIOS_WEB.items():
        cur.execute("INSERT INTO usuarios_app VALUES (%s, %s, %s, %s, %s)", (usuario, ph.hash(clave), secreto, nivel, bodega))
    cur.execute("DELETE FROM sesiones_app")
    for t in ("bodegas", "productos", "importadores", "lotes", "ordenes", "usuarios_app"):
        cur.execute(f"SELECT count(*) FROM {t}"); print(f"{t:14s} {cur.fetchone()[0]:>6,}".replace(",", "."))
