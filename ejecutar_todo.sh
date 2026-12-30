#!/usr/bin/env bash
# Prepara el laboratorio completo y ejecuta todas las pruebas con un solo comando.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ "$(id -u)" = "0" ]; then echo "No ejecutes este script como root: PostgreSQL no lo permite."; exit 1; fi
PGBIN=$(ls -d /usr/lib/postgresql/*/bin | sort -V | tail -1)
PGDATA="$HOME/sr_plataforma_pgdata"
YO=$(whoami)

echo "== 1. Entorno de Python"
if [ -z "${SR_SIN_VENV:-}" ]; then
  python3 -m venv .venv && source .venv/bin/activate
  pip install -q -r requirements.txt
  python3 -m playwright install chromium
fi

echo "== 2. Certificados de prueba"
bash scripts/generar_certificados.sh

echo "== 3. Base de datos PostgreSQL con TLS (puerto 5434)"
"$PGBIN/pg_ctl" -D "$PGDATA" stop -m fast >/dev/null 2>&1 || true
rm -rf "$PGDATA"
"$PGBIN/initdb" -D "$PGDATA" -U "$YO" --auth-local=peer --auth-host=reject -E UTF8 --locale=C.UTF-8 >/dev/null
cp config/servidor.crt config/servidor.key config/ca.crt "$PGDATA/"
chmod 600 "$PGDATA/servidor.key"
cat config/postgresql_lab.conf >> "$PGDATA/postgresql.conf"
sed "s/__SUPERUSUARIO__/$YO/" config/pg_hba_lab.conf > "$PGDATA/pg_hba.conf"
"$PGBIN/pg_ctl" -D "$PGDATA" -l "$PGDATA/servidor.log" -w start >/dev/null
psql -h /tmp -p 5434 -d postgres -q -v ON_ERROR_STOP=1 -f bd/01_esquema_roles.sql
psql -h /tmp -p 5434 -d postgres -q -v ON_ERROR_STOP=1 -f bd/02_cuenta_heredada.sql
python3 cargar_datos.py

echo "== 4. Pruebas de la base de datos"
python3 pruebas_bd.py | tee resultados/salida_bd.txt

echo "== 5. Pruebas en el navegador (configuraciones A, B y C)"
python3 pruebas_navegador.py | tee resultados/salida_navegador.txt

if [ -n "${ZAP_HOME:-}" ]; then
  echo "== 6. Escaneo con OWASP ZAP"
  python3 escaneo_zap.py | tee resultados/salida_zap.txt
fi
echo "Listo. Resultados en la carpeta resultados/"
