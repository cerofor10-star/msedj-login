package mx.gob.imss.edj.login.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import mx.gob.imss.edj.login.enums.TipoEvento;
import org.hibernate.annotations.ColumnTransformer;
import org.hibernate.annotations.Immutable;

import java.time.Instant;

/** edjbdds.edjt_evento_acceso: bitacora de solo insercion (nunca se actualiza ni se borra). */
@Entity
@Immutable
@Table(name = "edjt_evento_acceso", schema = "edjbdds")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class EventoAcceso {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "id_evento_acceso", updatable = false)
    private Long id;

    @Enumerated(EnumType.STRING)
    @Column(name = "tip_evento", nullable = false, updatable = false)
    private TipoEvento tipo;

    @Column(name = "id_usuario", updatable = false)
    private Long idUsuario;

    @Column(name = "des_cuenta_intentada", nullable = false, updatable = false)
    private String cuentaIntentada;

    @Column(name = "id_sesion", updatable = false)
    private Long idSesion;

    @Getter(AccessLevel.NONE)
    @Column(name = "des_ip", columnDefinition = "inet", updatable = false)
    @ColumnTransformer(write = "cast(? as inet)")
    private String ip;

    @Getter(AccessLevel.NONE)
    @Column(name = "des_agente_usuario", updatable = false)
    private String agenteUsuario;

    @Column(name = "des_detalle", updatable = false)
    private String detalle;

    @Column(name = "stp_evento", nullable = false, updatable = false)
    private Instant instante;

    @Getter(AccessLevel.NONE)
    @Column(name = "stp_alta", nullable = false, updatable = false)
    private Instant alta;

    @Getter(AccessLevel.NONE)
    @Column(name = "ref_usuario_alta", nullable = false, updatable = false)
    private String usuarioAlta;

    @Getter(AccessLevel.NONE)
    @Column(name = "ind_activo", nullable = false, updatable = false)
    private boolean activo;

    public static EventoAcceso nuevo(TipoEvento tipo, Long idUsuario, String cuentaIntentada, Long idSesion,
                                     String ip, String agenteUsuario, String detalle, Instant instante,
                                     String usuarioAlta) {
        EventoAcceso evento = new EventoAcceso();
        evento.tipo = tipo;
        evento.idUsuario = idUsuario;
        evento.cuentaIntentada = cuentaIntentada;
        evento.idSesion = idSesion;
        evento.ip = ip;
        evento.agenteUsuario = agenteUsuario;
        evento.detalle = detalle;
        evento.instante = instante;
        evento.alta = instante;
        evento.usuarioAlta = usuarioAlta;
        evento.activo = true;
        return evento;
    }
}
