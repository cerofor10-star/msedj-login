package mx.gob.imss.edj.login.dto.response;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.OffsetDateTime;
import java.util.List;

/**
 * Resultado de validar y de me. Token valido: todos los campos. Token no valido: solo {"valido": false}, sin
 * detalles (los campos nulos no se serializan).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record RespuestaValidacion(boolean valido, Long idUsuario, String cuenta, String nombre, Long idOoad,
                                  List<String> roles, Boolean ambitoNacional, OffsetDateTime expiraEl) {

    private static final RespuestaValidacion NO_VALIDO =
            new RespuestaValidacion(false, null, null, null, null, null, null, null);

    public static RespuestaValidacion noValido() {
        return NO_VALIDO;
    }
}
