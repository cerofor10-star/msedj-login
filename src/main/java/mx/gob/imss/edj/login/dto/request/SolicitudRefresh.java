package mx.gob.imss.edj.login.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** Refresh token JWT HS256 tal como lo entrego el login o el refresh anterior. */
public record SolicitudRefresh(@NotBlank @Size(max = SolicitudRefresh.MAX_REFRESH) String refreshToken) {

    public static final int MAX_REFRESH = 1024;

    @Override
    public String toString() {
        return "SolicitudRefresh[refreshToken=***]";
    }
}
