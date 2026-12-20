package mx.gob.imss.edj.login.service;

import mx.gob.imss.edj.login.util.DireccionIp;
import mx.gob.imss.edj.login.util.Textos;

/** Origen de la peticion que se guarda en sesiones y eventos: IP (inet) y agente de usuario truncado a 500. */
public record ContextoSolicitud(String ip, String agenteUsuario) {

    public static final int LONGITUD_AGENTE = 500;

    public static ContextoSolicitud de(String direccionRemota, String agenteUsuario) {
        return new ContextoSolicitud(DireccionIp.normalizar(direccionRemota), Textos.truncar(agenteUsuario, LONGITUD_AGENTE));
    }
}
