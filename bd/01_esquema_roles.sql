-- =====================================================================
-- Plataforma interna de Sinu River Ltda.: inventario, importadores y
-- órdenes de exportación. Esquema, roles, permisos, RLS y auditoría.
-- PostgreSQL 16 o superior. Uso exclusivamente académico.
-- =====================================================================
CREATE DATABASE plataforma;
\c plataforma
REVOKE ALL ON DATABASE plataforma FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SET password_encryption = 'scram-sha-256';

-- 1) Roles de grupo (NOLOGIN): los permisos se dan al rol, nunca a la persona
CREATE ROLE r_propietario   NOLOGIN;   -- dueño de los objetos; solo para cambios aprobados
CREATE ROLE r_administrador NOLOGIN;   -- TI: catálogos y mantenimiento
CREATE ROLE r_operativo     NOLOGIN;   -- bodega y comercial: stock y órdenes de su bodega
CREATE ROLE r_auditor       NOLOGIN;   -- control interno: solo lectura de evidencia
CREATE ROLE r_app           NOLOGIN;   -- cuenta técnica de la plataforma web

CREATE SCHEMA inventario AUTHORIZATION r_propietario;
SET search_path = inventario;

CREATE TABLE bodegas   (id smallint PRIMARY KEY, nombre text NOT NULL, ciudad text NOT NULL);
CREATE TABLE productos (id serial PRIMARY KEY, nombre text NOT NULL,
                        categoria text NOT NULL CHECK (categoria IN ('fruta','vino')));
CREATE TABLE lotes (
  id          bigserial PRIMARY KEY,
  producto_id int      NOT NULL REFERENCES productos(id),
  bodega_id   smallint NOT NULL REFERENCES bodegas(id),
  kilos       numeric(10,1) NOT NULL CHECK (kilos >= 0),
  estado      text NOT NULL DEFAULT 'disponible'
              CHECK (estado IN ('disponible','reservado','despachado','merma')),
  actualizado timestamptz NOT NULL DEFAULT now());
CREATE TABLE importadores (
  id              serial PRIMARY KEY,
  razon_social    text NOT NULL,
  pais            text NOT NULL,
  contacto_email  text NOT NULL,          -- dato personal del contacto
  telefono        text,                   -- dato personal del contacto
  condiciones_pago text NOT NULL);        -- dato comercial reservado
CREATE TABLE ordenes (
  id               bigserial PRIMARY KEY,
  importador_id    int      NOT NULL REFERENCES importadores(id),
  lote_id          bigint   NOT NULL REFERENCES lotes(id),
  bodega_id        smallint NOT NULL REFERENCES bodegas(id),
  kilos            numeric(10,1) NOT NULL CHECK (kilos > 0),
  precio_usd       numeric(12,2) NOT NULL CHECK (precio_usd > 0),
  estado           text NOT NULL DEFAULT 'abierta' CHECK (estado IN ('abierta','cerrada','anulada')),
  motivo_anulacion text,
  creado_por       text NOT NULL DEFAULT session_user,
  creado           timestamptz NOT NULL DEFAULT now());
CREATE TABLE usuarios_app (               -- usuarios de la plataforma web
  usuario      text PRIMARY KEY,
  clave_hash   text NOT NULL,             -- Argon2id
  totp_secreto text NOT NULL,             -- segundo factor (en producción, cifrado)
  nivel        text NOT NULL CHECK (nivel IN ('administrativo','operativo')),
  bodega_id    smallint REFERENCES bodegas(id));
CREATE TABLE sesiones_app (
  sid_hash  text PRIMARY KEY,             -- se guarda el hash, no el identificador
  usuario   text NOT NULL REFERENCES usuarios_app(usuario),
  csrf      text NOT NULL,
  mfa_ok    boolean NOT NULL DEFAULT false,
  expira    timestamptz NOT NULL);
CREATE TABLE usuarios_bodega (usuario text PRIMARY KEY, bodega_id smallint NOT NULL REFERENCES bodegas(id));
CREATE TABLE auditoria (
  id bigserial PRIMARY KEY, momento timestamptz NOT NULL DEFAULT clock_timestamp(),
  usuario text NOT NULL DEFAULT session_user, tabla text, operacion text, fila_id bigint, detalle jsonb);

CREATE VIEW v_stock AS
  SELECT l.id AS lote, p.nombre AS producto, p.categoria, b.nombre AS bodega, l.bodega_id, l.kilos, l.estado
  FROM lotes l JOIN productos p ON p.id = l.producto_id JOIN bodegas b ON b.id = l.bodega_id;
CREATE VIEW v_ordenes_auditoria AS          -- evidencia sin datos de contacto
  SELECT o.id, o.importador_id, i.pais, o.bodega_id, o.kilos, o.precio_usd, o.estado,
         o.motivo_anulacion, o.creado_por, o.creado
  FROM ordenes o JOIN importadores i ON i.id = o.importador_id;

-- 2) Funciones (permiso de EJECUCIÓN)
CREATE FUNCTION fn_anular_orden(p_id bigint, p_motivo text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = inventario AS $$
DECLARE v_bodega smallint;
BEGIN
  IF length(coalesce(p_motivo,'')) < 10 THEN RAISE EXCEPTION 'motivo obligatorio (10 caracteres o más)'; END IF;
  SELECT bodega_id INTO v_bodega FROM ordenes WHERE id = p_id AND estado = 'abierta';
  IF NOT FOUND THEN RAISE EXCEPTION 'orden % no existe o no está abierta', p_id; END IF;
  IF v_bodega <> coalesce(nullif(current_setting('app.bodega_id', true),'')::smallint,
                         (SELECT bodega_id FROM usuarios_bodega WHERE usuario = session_user)) THEN
    RAISE EXCEPTION 'la orden % pertenece a otra bodega', p_id; END IF;
  UPDATE ordenes SET estado = 'anulada', motivo_anulacion = p_motivo WHERE id = p_id;
  RETURN 'anulada';
END $$;
CREATE FUNCTION fn_purgar_sesiones() RETURNS integer
LANGUAGE sql SECURITY DEFINER SET search_path = inventario AS $$
  WITH b AS (DELETE FROM sesiones_app WHERE expira < now() RETURNING 1) SELECT count(*)::int FROM b $$;
CREATE FUNCTION fn_resumen_auditoria(p_desde date) RETURNS TABLE(usuario text, tabla text, operacion text, total bigint)
LANGUAGE sql STABLE SET search_path = inventario AS $$
  SELECT usuario, tabla, operacion, count(*) FROM auditoria WHERE momento >= p_desde GROUP BY 1,2,3 ORDER BY 4 DESC $$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA inventario FROM PUBLIC;

-- 3) Auditoría automática y registro de solo anexión
CREATE FUNCTION f_auditar() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = inventario AS $$
BEGIN
  INSERT INTO auditoria(tabla, operacion, fila_id, detalle)
  VALUES (TG_TABLE_NAME, TG_OP, (CASE WHEN TG_OP='DELETE' THEN OLD.id ELSE NEW.id END)::bigint,
          CASE WHEN TG_OP='UPDATE' THEN jsonb_build_object('antes', to_jsonb(OLD), 'despues', to_jsonb(NEW)) END);
  RETURN COALESCE(NEW, OLD);
END $$;
CREATE FUNCTION f_bloquear_cambios() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'la auditoría es de solo anexión'; END $$;
REVOKE EXECUTE ON FUNCTION f_auditar(), f_bloquear_cambios() FROM PUBLIC;
CREATE TRIGGER t_aud_ordenes   AFTER INSERT OR UPDATE OR DELETE ON ordenes   FOR EACH ROW EXECUTE FUNCTION f_auditar();
CREATE TRIGGER t_aud_lotes     AFTER UPDATE OR DELETE ON lotes              FOR EACH ROW EXECUTE FUNCTION f_auditar();
CREATE TRIGGER t_aud_productos AFTER INSERT OR UPDATE OR DELETE ON productos FOR EACH ROW EXECUTE FUNCTION f_auditar();
CREATE TRIGGER t_aud_inmutable BEFORE UPDATE OR DELETE ON auditoria FOR EACH ROW EXECUTE FUNCTION f_bloquear_cambios();
CREATE TRIGGER t_aud_truncate  BEFORE TRUNCATE ON auditoria FOR EACH STATEMENT EXECUTE FUNCTION f_bloquear_cambios();

DO $$ DECLARE o record; BEGIN
  FOR o IN SELECT c.relname, c.relkind FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
           WHERE n.nspname='inventario' AND c.relkind IN ('r','v') LOOP
    EXECUTE format('ALTER %s inventario.%I OWNER TO r_propietario',
                   CASE o.relkind WHEN 'v' THEN 'VIEW' ELSE 'TABLE' END, o.relname);
  END LOOP;
  FOR o IN SELECT p.oid::regprocedure AS f FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
           WHERE n.nspname='inventario' LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO r_propietario', o.f);
  END LOOP; END $$;

-- 4) Permisos mínimos: SELECT (lectura), INSERT y UPDATE (escritura),
--    EXECUTE (ejecución) y DELETE (eliminación), cada uno sobre objetos concretos
GRANT CONNECT ON DATABASE plataforma TO r_administrador, r_operativo, r_auditor, r_app;
GRANT USAGE ON SCHEMA inventario TO r_administrador, r_operativo, r_auditor, r_app;

-- Administrador de TI: mantiene catálogos y sesiones; no ve órdenes ni contactos
GRANT SELECT, INSERT, UPDATE ON bodegas, productos TO r_administrador;
GRANT SELECT ON v_stock TO r_administrador;
GRANT USAGE ON SEQUENCE productos_id_seq TO r_administrador;
GRANT SELECT (usuario, expira), DELETE ON sesiones_app TO r_administrador;   -- cerrar sesiones ante un incidente
GRANT EXECUTE ON FUNCTION fn_purgar_sesiones() TO r_administrador;

-- Usuario operativo: stock y órdenes de su bodega; no borra, anula con motivo
GRANT SELECT ON v_stock, productos, bodegas TO r_operativo;
GRANT SELECT, UPDATE (estado, kilos, actualizado) ON lotes TO r_operativo;
GRANT SELECT (id, razon_social, pais) ON importadores TO r_operativo;
GRANT SELECT, INSERT (importador_id, lote_id, bodega_id, kilos, precio_usd) ON ordenes TO r_operativo;
GRANT USAGE ON SEQUENCE ordenes_id_seq TO r_operativo;
GRANT SELECT ON usuarios_bodega TO r_operativo;
GRANT EXECUTE ON FUNCTION fn_anular_orden(bigint, text) TO r_operativo;

-- Auditor: solo lectura de evidencia; nunca modifica
GRANT SELECT ON auditoria, v_ordenes_auditoria TO r_auditor;
GRANT EXECUTE ON FUNCTION fn_resumen_auditoria(date) TO r_auditor;

-- Cuenta de la plataforma web
GRANT SELECT ON v_stock, productos, bodegas, usuarios_app TO r_app;
GRANT SELECT (id, razon_social, pais) ON importadores TO r_app;
GRANT SELECT, INSERT (importador_id, lote_id, bodega_id, kilos, precio_usd) ON ordenes TO r_app;
GRANT SELECT, UPDATE (estado, actualizado) ON lotes TO r_app;
GRANT SELECT, INSERT, UPDATE (mfa_ok, expira), DELETE ON sesiones_app TO r_app;
GRANT USAGE ON SEQUENCE ordenes_id_seq TO r_app;
GRANT EXECUTE ON FUNCTION fn_anular_orden(bigint, text) TO r_app;

-- 5) Seguridad por fila (RLS): cada operativo y la plataforma ven solo su bodega
ALTER TABLE ordenes ENABLE ROW LEVEL SECURITY;
ALTER TABLE lotes   ENABLE ROW LEVEL SECURITY;
CREATE POLICY p_ordenes_operativo ON ordenes TO r_operativo
  USING (bodega_id = (SELECT bodega_id FROM usuarios_bodega WHERE usuario = session_user))
  WITH CHECK (bodega_id = (SELECT bodega_id FROM usuarios_bodega WHERE usuario = session_user));
CREATE POLICY p_lotes_operativo ON lotes TO r_operativo
  USING (bodega_id = (SELECT bodega_id FROM usuarios_bodega WHERE usuario = session_user));
CREATE POLICY p_ordenes_app ON ordenes TO r_app
  USING (bodega_id = nullif(current_setting('app.bodega_id', true),'')::smallint)
  WITH CHECK (bodega_id = nullif(current_setting('app.bodega_id', true),'')::smallint);
CREATE POLICY p_lotes_app ON lotes TO r_app
  USING (bodega_id = nullif(current_setting('app.bodega_id', true),'')::smallint);
-- v_stock (stock no sensible) y v_ordenes_auditoria (evidencia completa para el auditor)
-- se ejecutan con los permisos del dueño de la vista; las órdenes con precio solo se leen así.

-- 6) Usuarios con inicio de sesión: uno por persona o sistema, cada uno en un solo rol
CREATE ROLE adm_jperez         LOGIN PASSWORD 'Lab-Adm-2026!x' IN ROLE r_administrador CONNECTION LIMIT 2  VALID UNTIL '2027-06-30';
CREATE ROLE ope_bodega_curico  LOGIN PASSWORD 'Lab-Ope1-2026!' IN ROLE r_operativo     CONNECTION LIMIT 3  VALID UNTIL '2027-06-30';
CREATE ROLE ope_bodega_rancagua LOGIN PASSWORD 'Lab-Ope2-2026!' IN ROLE r_operativo    CONNECTION LIMIT 3  VALID UNTIL '2027-06-30';
CREATE ROLE aud_control        LOGIN PASSWORD 'Lab-Aud-2026!x' IN ROLE r_auditor       CONNECTION LIMIT 2  VALID UNTIL '2027-03-31';
CREATE ROLE app_plataforma     LOGIN PASSWORD 'Lab-App-2026!x' IN ROLE r_app           CONNECTION LIMIT 30;
ALTER ROLE app_plataforma SET statement_timeout = '5s';
