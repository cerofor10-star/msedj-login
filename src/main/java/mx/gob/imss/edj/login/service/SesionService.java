package mx.gob.imss.edj.login.service;

import mx.gob.imss.edj.login.dto.response.RespuestaToken;
import mx.gob.imss.edj.login.dto.response.RespuestaValidacion;

import java.util.Optional;

/** Renovacion, validacion y cierre de sesiones. */
public interface SesionService {

    /** Rota el refresh token y emite un token de acceso nuevo. */
    RespuestaToken renovar(String refreshToken, ContextoSolicitud contexto);

    /** Datos del token si es valido y su sesion sigue vigente; vacio en otro caso. No escribe en la base. */
    Optional<RespuestaValidacion> validar(String tokenAcceso);

    /** Revoca la sesion del token de acceso. Idempotente. */
    void cerrar(String tokenAcceso, String refreshToken, ContextoSolicitud contexto);
}
