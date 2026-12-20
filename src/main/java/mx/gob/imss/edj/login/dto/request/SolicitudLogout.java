package mx.gob.imss.edj.login.dto.request;

import jakarta.validation.constraints.Size;

/** Cuerpo opcional del logout: el refresh token de la misma sesion (si no corresponde, se ignora). */
public record SolicitudLogout(@Size(min = 1, max = SolicitudRefresh.MAX_REFRESH) String refreshToken) {

    @Override
    public String toString() {
        return "SolicitudLogout[refreshToken=***]";
    }
}
