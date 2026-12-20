package mx.gob.imss.edj.login.security;

import java.time.Instant;
import java.util.List;

/** Claims verificados de un token de acceso. */
public record DatosTokenAcceso(Long idUsuario, Long idSesion, String cuenta, String nombre, Long idOoad,
                               List<String> roles, boolean ambitoNacional, Instant expira) {

    public DatosTokenAcceso {
        roles = List.copyOf(roles);
    }
}
