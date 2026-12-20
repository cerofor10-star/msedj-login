package mx.gob.imss.edj.login.soporte;

import mx.gob.imss.edj.login.util.Crypto;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Instant;
import java.sql.Timestamp;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Datos de prueba creados directamente en edj_login_pruebas (la unica base donde las pruebas escriben). Cada
 * usuario es nuevo para que las pruebas no se afecten entre si.
 */
public final class DatosPrueba {

    /** Contrasena sintetica de los usuarios creados por las pruebas. */
    public static final String CLAVE = "Clave.Prueba.2031";
    /** Contrasena de prueba de los usuarios demo locales (seeds/demo/README.md), con hash {bcrypt}. */
    public static final String CLAVE_DEMO = "Demo.Juridico.2026";
    public static final String HASH_CLAVE = Crypto.hashPBKDF2_SHA256(CLAVE);
    private static final AtomicInteger SECUENCIA = new AtomicInteger();

    public record UsuarioPrueba(long id, String cuenta, String matricula) {
        public String cuentaCompleta() {
            return "metro\\" + cuenta;
        }
    }

    private final JdbcTemplate jdbc;

    public DatosPrueba(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public UsuarioPrueba crearUsuario(String tipoCuenta, String hash) {
        int n = SECUENCIA.incrementAndGet();
        String cuenta = "it.u" + n;
        String matricula = "PERSONAL".equals(tipoCuenta) ? "ITM" + n : null;
        Long id = jdbc.queryForObject("""
                INSERT INTO edjbdds.edjt_usuario (tip_cuenta, cve_dominio, cve_cuenta, num_matricula, nom_usuario, id_ooad,
                    cve_password, ref_usuario_alta)
                VALUES (?, 'metro', ?, ?, ?, (SELECT min(id_ooad) FROM edjbdds.edjc_ooad), ?, 'PRUEBAS')
                RETURNING id_usuario
                """, Long.class, tipoCuenta, cuenta, matricula, "Usuario de prueba " + n, hash);
        jdbc.update("""
                INSERT INTO edjbdds.edjt_usuario_rol (id_usuario, id_rol, ref_usuario_alta)
                SELECT ?, id_rol, 'PRUEBAS' FROM edjbdds.edjc_rol WHERE cve_rol = 'OPERATIVO'
                """, id);
        return new UsuarioPrueba(id, cuenta, matricula);
    }

    public UsuarioPrueba crearPersonal() {
        return crearUsuario("PERSONAL", HASH_CLAVE);
    }

    public void darDeBaja(long idUsuario) {
        jdbc.update("""
                UPDATE edjbdds.edjt_usuario SET ind_activo = false, stp_baja = now(), ref_usuario_baja = 'PRUEBAS',
                    des_motivo_baja = 'Baja de prueba' WHERE id_usuario = ?
                """, idUsuario);
    }

    /** Solo en la base de pruebas: registra un hash en cve_password. */
    public void fijarHash(long idUsuario, String hash) {
        jdbc.update("UPDATE edjbdds.edjt_usuario SET cve_password = ? WHERE id_usuario = ?", hash, idUsuario);
    }

    public long idUsuario(String dominio, String cuenta) {
        return jdbc.queryForObject("SELECT id_usuario FROM edjbdds.edjt_usuario WHERE cve_dominio = ? AND cve_cuenta = ?",
                Long.class, dominio, cuenta);
    }

    public List<Map<String, Object>> eventos(long idUsuario) {
        return jdbc.queryForList("""
                SELECT tip_evento, des_detalle, des_cuenta_intentada, ref_usuario_alta, id_sesion, stp_evento,
                       host(des_ip) AS ip, des_agente_usuario
                FROM edjbdds.edjt_evento_acceso WHERE id_usuario = ? ORDER BY id_evento_acceso
                """, idUsuario);
    }

    public List<Map<String, Object>> eventosPorCuenta(String cuenta) {
        return jdbc.queryForList("""
                SELECT tip_evento, des_detalle, id_usuario, ref_usuario_alta FROM edjbdds.edjt_evento_acceso
                WHERE des_cuenta_intentada = ? ORDER BY id_evento_acceso
                """, cuenta);
    }

    public long totalEventos() {
        return jdbc.queryForObject("SELECT count(*) FROM edjbdds.edjt_evento_acceso", Long.class);
    }

    public List<Map<String, Object>> sesiones(long idUsuario) {
        return jdbc.queryForList("""
                SELECT id_sesion, des_hash_refresh_token, stp_emision, stp_expiracion, stp_revocacion,
                       des_motivo_revocacion, id_sesion_anterior, host(des_ip) AS ip, des_agente_usuario,
                       stp_ultimo_uso, ref_usuario_alta, ref_usuario_modifica, stp_modificacion
                FROM edjbdds.edjt_sesion WHERE id_usuario = ? ORDER BY id_sesion
                """, idUsuario);
    }

    public static Instant instante(Object valor) {
        return valor == null ? null : ((Timestamp) valor).toInstant();
    }
}
