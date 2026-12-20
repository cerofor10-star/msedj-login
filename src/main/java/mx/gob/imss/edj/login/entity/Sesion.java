package mx.gob.imss.edj.login.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.ColumnTransformer;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;

/**
 * edjbdds.edjt_sesion. Solo se inserta (login y rotacion) y, despues, solo cambian la revocacion, el ultimo uso
 * y el control mediante consultas de actualizacion por columna (N-03, reglas_backend.md seccion 14). Las columnas
 * inmutables llevan updatable=false; las que solo cambian por consulta llevan insertable=false.
 */
@Entity
@Table(name = "edjt_sesion", schema = "edjbdds")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class Sesion {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "id_sesion", updatable = false)
    private Long id;

    @Column(name = "id_usuario", nullable = false, updatable = false)
    private Long idUsuario;

    /** SHA-256 hexadecimal del refresh token; nunca el token. */
    @Getter(AccessLevel.NONE)
    @JdbcTypeCode(SqlTypes.CHAR)
    @Column(name = "des_hash_refresh_token", length = 64, nullable = false, updatable = false)
    private String hashRefreshToken;

    @Column(name = "stp_emision", nullable = false, updatable = false)
    private Instant emision;

    @Column(name = "stp_expiracion", nullable = false, updatable = false)
    private Instant expiracion;

    @Column(name = "stp_revocacion", insertable = false, updatable = false)
    private Instant revocacion;

    @Column(name = "des_motivo_revocacion", insertable = false, updatable = false)
    private String motivoRevocacion;

    @Column(name = "id_sesion_anterior", updatable = false)
    private Long idSesionAnterior;

    @Getter(AccessLevel.NONE)
    @Column(name = "des_ip", columnDefinition = "inet", updatable = false)
    @ColumnTransformer(write = "cast(? as inet)")
    private String ip;

    @Getter(AccessLevel.NONE)
    @Column(name = "des_agente_usuario", updatable = false)
    private String agenteUsuario;

    @Column(name = "stp_ultimo_uso", insertable = false, updatable = false)
    private Instant ultimoUso;

    @Getter(AccessLevel.NONE)
    @Column(name = "stp_alta", nullable = false, updatable = false)
    private Instant alta;

    @Getter(AccessLevel.NONE)
    @Column(name = "ref_usuario_alta", nullable = false, updatable = false)
    private String usuarioAlta;

    @Getter(AccessLevel.NONE)
    @Column(name = "ind_activo", nullable = false, updatable = false)
    private boolean activo;

    /** Sesion nueva (login o rotacion). */
    public static Sesion nueva(Long idUsuario, String hashRefreshToken, Instant emision, Instant expiracion,
                               Long idSesionAnterior, String ip, String agenteUsuario, String usuarioAlta) {
        Sesion sesion = new Sesion();
        sesion.idUsuario = idUsuario;
        sesion.hashRefreshToken = hashRefreshToken;
        sesion.emision = emision;
        sesion.expiracion = expiracion;
        sesion.idSesionAnterior = idSesionAnterior;
        sesion.ip = ip;
        sesion.agenteUsuario = agenteUsuario;
        sesion.alta = emision;
        sesion.usuarioAlta = usuarioAlta;
        sesion.activo = true;
        return sesion;
    }

    /** Hash almacenado, solo para comparaciones en tiempo constante. */
    public String hashRefreshToken() {
        return hashRefreshToken;
    }

    public boolean revocada() {
        return revocacion != null;
    }

    @Override
    public String toString() {
        return "Sesion[id=" + id + "]";
    }
}
