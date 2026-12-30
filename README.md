# Sinu River: plataforma web segura, atacada y medida

Laboratorio de seguridad web y bases de datos. Una plataforma de inventario y órdenes de exportación (Flask + PostgreSQL)
se ataca en tres configuraciones para medir cuánto protege cada control.

**Tecnologías:** Python · Flask · PostgreSQL (RLS, SCRAM-SHA-256, TLS 1.3) · Argon2id · MFA TOTP · Playwright · OWASP ZAP · Bash

## Resultados

| Ataque | A: sin controles | B: solo encabezados | C: encabezados + código seguro |
|---|---|---|---|
| XSS reflejado (10 cargas) | 10 ejecutadas | 0 | 0 |
| Robo de la cookie de sesión | Sí | No | No |
| Clickjacking (5 páginas) | 5 | 0 | 0 |
| CSRF: orden falsa creada | Sí | No | No |
| Fijación de sesión | Sí | Sí | No |
| Inyección SQL: correos expuestos | 1200 | 1200 | 0 |
| Tipos de alerta de OWASP ZAP (riesgo alto, medio o bajo) | 10 | 2 | 0 |

- **48 de 48** pruebas de autenticación y autorización de la base aprobadas.
- Privilegios de la cuenta de la aplicación: del **100 %** con la cuenta heredada al **24 %** con permisos mínimos.
- Conclusión: los encabezados frenan los ataques en el navegador, pero la inyección SQL solo se detiene corrigiendo el código.

Las salidas completas están en [`resultados/`](resultados/).

## Contenido

| Archivo | Qué contiene |
|---|---|
| `bd/01_esquema_roles.sql` | Esquema, 4 roles con permisos mínimos, seguridad por fila (RLS), funciones y auditoría de solo anexión |
| `config/pg_hba_lab.conf` | Autenticación: TLS obligatorio, SCRAM-SHA-256 y certificado de cliente para el administrador |
| `app.py` | Plataforma web (Flask): contraseña + código MFA, encabezados HTTP, CSRF, sesión y permisos |
| `pruebas_bd.py` | 48 pruebas de autenticación y autorización, y medición de riesgos antes y después |
| `pruebas_navegador.py` | 10 pruebas en un navegador real (Chromium) contra las configuraciones A, B y C |
| `escaneo_zap.py` | Escaneo con OWASP ZAP de las configuraciones A, B y C (opcional) |
| `resultados/` | Salidas de la ejecución documentada |

Configuraciones que se comparan:

- **A**: situación inicial del caso (sin encabezados, código vulnerable, cuenta de BD heredada).
- **B**: solo encabezados HTTP y cookie protegida; el código sigue vulnerable.
- **C**: encabezados y código seguro (consultas parametrizadas, escape de salida, CSRF, permisos mínimos).

> Uso exclusivamente académico. Las contraseñas y certificados son de prueba y no deben usarse en producción.
> La configuración A es vulnerable a propósito: ejecútala solo en tu equipo (escucha en 127.0.0.1).

## Requisitos (Ubuntu 22.04 o 24.04, por ejemplo en VirtualBox)

```bash
sudo apt update
sudo apt install -y git python3-venv python3-pip postgresql openssl
```

El script crea un entorno virtual (`.venv`) e instala Flask, psycopg, Playwright y Chromium.
La primera vez, Playwright puede pedir dependencias del sistema: `sudo .venv/bin/python -m playwright install-deps chromium`.

## Cómo ejecutarlo (un solo comando)

```bash
git clone https://github.com/josebrettlugo/lab-sinuriver-plataforma.git
cd lab-sinuriver-plataforma
bash scripts/ejecutar_todo.sh
```

No lo ejecutes como `root`. Al terminar, cada prueba de la base debe decir **APROBADA** y la tabla del navegador
debe mostrar los ataques que funcionan en A y que se bloquean en C.

**Escaneo con OWASP ZAP (opcional).** Descarga ZAP 2.17 para Linux desde https://www.zaproxy.org/download/,
instala Java 17 o superior (`sudo apt install -y openjdk-17-jre`), descomprime ZAP y ejecuta:

```bash
ZAP_HOME=~/ZAP_2.17.1 bash scripts/ejecutar_todo.sh
```

## Demostración manual en el navegador

1. `source .venv/bin/activate && SR_ENCABEZADOS=0 SR_CODIGO_SEGURO=0 python3 app.py` (configuración A)
2. Abre `https://localhost:8443/login`, acepta el certificado de prueba y entra con `ope.curico` / `Bodega-Curico-2026`.
3. Código MFA: `python3 -c "import pyotp; print(pyotp.TOTP('KNUW45KSNF3GK4RNJ5YGKQ3VOJUWG3ZN').now())"`
   (o agrega ese secreto en Google Authenticator).
4. Busca `<img src=x onerror=alert(1)>` en *Buscar lotes*: aparece la alerta (XSS).
5. Detén la app y repítelo con `SR_ENCABEZADOS=1 SR_CODIGO_SEGURO=1 python3 app.py` (configuración C): no ocurre nada.
6. Para ver los encabezados: F12 → Red → cualquier página → Encabezados de respuesta.

## Estructura

```
lab-sinuriver-plataforma/
├── app.py, conexion.py, cargar_datos.py
├── pruebas_bd.py, pruebas_navegador.py, escaneo_zap.py
├── atacante/              Páginas del "sitio atacante" (clickjacking y CSRF)
├── bd/                    Esquema, roles, permisos, RLS, auditoría y cuenta heredada
├── config/                pg_hba.conf y postgresql.conf de laboratorio (los certificados se generan)
├── scripts/               ejecutar_todo.sh y generar_certificados.sh
└── resultados/            Salidas de la ejecución documentada
```

## Autoría

José Brett Lugo y Matías Lagos. Seguridad Web y Bases de Datos, Ingeniería en Ciberseguridad,
Instituto Profesional San Sebastián (IPSS), 2026. Sinu River Ltda. es el caso de estudio de la asignatura.

Laboratorio anterior del mismo caso: [lab-sinuriver](https://github.com/josebrettlugo/lab-sinuriver).

Desarrollado con apoyo de inteligencia artificial (Claude).
