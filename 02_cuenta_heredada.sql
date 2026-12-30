-- Situación ANTES de las mejoras (solo para medir el riesgo): la plataforma
-- se conectaba con una cuenta que hereda los privilegios del dueño de los objetos.
\c plataforma
CREATE ROLE app_legado LOGIN PASSWORD 'Lab-Legado-2026!' IN ROLE r_propietario;
GRANT CONNECT ON DATABASE plataforma TO app_legado;
