package mx.gob.imss.edj.login.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import mx.gob.imss.edj.login.security.ExtractorBearer;

/** Token de acceso que otro microservicio quiere validar. */
public record SolicitudValidar(@NotBlank @Size(max = ExtractorBearer.LONGITUD_MAXIMA_TOKEN) String token) {

    @Override
    public String toString() {
        return "SolicitudValidar[token=***]";
    }
}
