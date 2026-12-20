package mx.gob.imss.edj.login.helpers;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Escribe el sobre ResponseServiceDto en respuestas que se generan fuera de Spring MVC (filtros y Spring
 * Security), con code igual al estado HTTP y un mensaje aprobado.
 */
@Component
public class EscritorRespuestaError {

    private final HelpersResponseService helpers;
    private final JsonMapper mapper;

    public EscritorRespuestaError(HelpersResponseService helpers, JsonMapper mapper) {
        this.helpers = helpers;
        this.mapper = mapper;
    }

    public void escribir(HttpServletResponse respuesta, HttpStatus estado, String mensajeAprobado) throws IOException {
        respuesta.setStatus(estado.value());
        respuesta.setContentType(MediaType.APPLICATION_JSON_VALUE);
        respuesta.setCharacterEncoding(StandardCharsets.UTF_8.name());
        respuesta.getOutputStream().write(mapper.writeValueAsBytes(helpers.buildError(mensajeAprobado, estado)));
    }
}
