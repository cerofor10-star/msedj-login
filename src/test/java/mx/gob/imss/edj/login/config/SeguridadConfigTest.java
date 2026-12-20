package mx.gob.imss.edj.login.config;

import mx.gob.imss.edj.login.helpers.EscritorRespuestaError;
import mx.gob.imss.edj.login.helpers.HelpersResponseService;
import mx.gob.imss.edj.login.helpers.MensajesRespuesta;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.BadCredentialsException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/** Respuestas de Spring Security fuera de MVC: 401/403 con sobre y code igual al estado, nunca 500. */
class SeguridadConfigTest {

    private final JsonMapper mapper = JsonMapper.builder().build();
    private final EscritorRespuestaError escritor = new EscritorRespuestaError(new HelpersResponseService(), mapper);
    private final SeguridadConfig config = new SeguridadConfig();

    @Test
    void puntoDeEntradaResponde401ConSobre() throws Exception {
        MockHttpServletResponse respuesta = new MockHttpServletResponse();
        config.puntoEntrada(escritor).commence(new MockHttpServletRequest(), respuesta,
                new BadCredentialsException("dato-sintetico"));
        JsonNode cuerpo = mapper.readTree(respuesta.getContentAsString(StandardCharsets.UTF_8));
        assertThat(respuesta.getStatus()).isEqualTo(401);
        assertThat(respuesta.getContentType()).startsWith("application/json");
        assertThat(cuerpo.get("code").asInt()).isEqualTo(401);
        assertThat(cuerpo.get("success").asBoolean()).isFalse();
        assertThat(cuerpo.get("businessMessage").asString()).isEqualTo(MensajesRespuesta.NO_AUTENTICADO);
        assertThat(respuesta.getContentAsString(StandardCharsets.UTF_8)).doesNotContain("dato-sintetico");
    }

    @Test
    void accesoDenegadoResponde403ConSobre() throws Exception {
        MockHttpServletResponse respuesta = new MockHttpServletResponse();
        config.accesoDenegado(escritor).handle(new MockHttpServletRequest(), respuesta,
                new AccessDeniedException("dato-sintetico"));
        JsonNode cuerpo = mapper.readTree(respuesta.getContentAsString(StandardCharsets.UTF_8));
        assertThat(respuesta.getStatus()).isEqualTo(403);
        assertThat(cuerpo.get("code").asInt()).isEqualTo(403);
        assertThat(cuerpo.get("businessMessage").asString()).isEqualTo(MensajesRespuesta.NO_AUTORIZADO);
    }
}
