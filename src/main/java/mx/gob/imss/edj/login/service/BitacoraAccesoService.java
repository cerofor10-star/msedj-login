package mx.gob.imss.edj.login.service;

import mx.gob.imss.edj.login.enums.TipoEvento;

import java.time.Instant;

/** Registro de eventos de acceso en edjt_evento_acceso (solo insercion, en la transaccion del caso de uso). */
public interface BitacoraAccesoService {

    /** Actor tecnico de ref_usuario_alta/modifica cuando el actor no es el usuario o no se conoce. */
    String ACTOR_SERVICIO = "msedj-login";

    void registrar(TipoEvento tipo, Long idUsuario, String cuenta, Long idSesion, ContextoSolicitud contexto,
                   String detalle, Instant instante, String actor);
}
