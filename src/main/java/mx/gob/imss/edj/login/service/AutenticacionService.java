package mx.gob.imss.edj.login.service;

import mx.gob.imss.edj.login.dto.request.SolicitudLogin;
import mx.gob.imss.edj.login.dto.response.RespuestaToken;

/** Inicio de sesion con usuario y contrasena. */
public interface AutenticacionService {

    /**
     * Valida credenciales y, si son correctas, crea la sesion y emite los tokens.
     *
     * @throws mx.gob.imss.edj.login.exception.CredencialesInvalidasException ante cualquier fallo (mismo mensaje)
     */
    RespuestaToken login(SolicitudLogin solicitud, ContextoSolicitud contexto);
}
