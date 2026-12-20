package mx.gob.imss.edj.login.integracion;

import mx.gob.imss.edj.login.config.EdjPropiedades;
import mx.gob.imss.edj.login.helpers.MensajesRespuesta;
import mx.gob.imss.edj.login.soporte.IntegracionBase;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Arranque real por main() (zona horaria, validacion de configuracion, ddl-auto=validate contra el esquema
 * bd-v1.7) y comportamiento HTTP transversal: health, seguridad, limites de entrada y negociacion Accept.
 */
@SpringBootTest(useMainMethod = SpringBootTest.UseMainMethod.ALWAYS)
class LoginApplicationSmokeIT extends IntegracionBase {

    @Autowired
    private EdjPropiedades propiedades;

    @Test
    void vigenciasYLimitesDeApplicationYml() {
        assertThat(propiedades.jwt().expiracionMinutos()).isEqualTo(30);
        assertThat(propiedades.jwt().emisor()).isEqualTo("msedj-login");
        assertThat(propiedades.refresh().expiracionMinutos()).isEqualTo(32);
        assertThat(propiedades.sesion().duracionMaximaHoras()).isEqualTo(12);
        assertThat(propiedades.autenticacion().intentosMaximos()).isEqualTo(5);
        assertThat(propiedades.autenticacion().ventanaBloqueoMinutos()).isEqualTo(15);
        assertThat(propiedades.autenticacion().tipo()).isEqualTo("base-datos");
        assertThat(java.util.TimeZone.getDefault().getID()).isEqualTo("America/Mexico_City");
    }

    @Test
    void actuatorPublicaHealthInfoYMetricsYNadaMas() throws Exception {
        mvc.perform(get("/actuator/health")).andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP")).andExpect(jsonPath("$.components").doesNotExist());
        mvc.perform(get("/actuator/info")).andExpect(status().isOk())
                .andExpect(jsonPath("$.app.name").value("msedj-login"));
        mvc.perform(get("/actuator/metrics")).andExpect(status().isOk())
                .andExpect(jsonPath("$.names").isArray());
        mvc.perform(get("/actuator/metrics/jvm.memory.used")).andExpect(status().isOk());
        mvc.perform(get("/actuator")).andExpect(status().isOk())
                .andExpect(jsonPath("$._links.health").exists()).andExpect(jsonPath("$._links.info").exists())
                .andExpect(jsonPath("$._links.metrics").exists()).andExpect(jsonPath("$._links.env").doesNotExist());
        mvc.perform(get("/actuator/env")).andExpect(status().isNotFound());
    }

    @Test
    void rutasNoPublicasSeDeneganConSobre401YMetodoIncorrectoEs405() throws Exception {
        mvc.perform(get("/api/v1/otra")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value(401))
                .andExpect(jsonPath("$.businessMessage").value(MensajesRespuesta.NO_AUTENTICADO));
        mvc.perform(get("/api/v1/auth/login")).andExpect(status().isMethodNotAllowed())
                .andExpect(jsonPath("$.code").value(405))
                .andExpect(header().exists(HttpHeaders.ALLOW));
    }

    @Test
    void jsonMalFormadoTipoDeContenidoYCuerpoGrande() throws Exception {
        mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON).content("{\"usuario\":"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value(400));
        mvc.perform(post("/api/v1/auth/login").contentType(MediaType.TEXT_PLAIN).content("x"))
                .andExpect(status().isUnsupportedMediaType()).andExpect(jsonPath("$.code").value(415));
        String grande = "{\"usuario\":\"" + "x".repeat(16_400) + "\",\"contrasena\":\"y\"}";
        mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON).content(grande))
                .andExpect(status().isContentTooLarge()).andExpect(jsonPath("$.code").value(413))
                .andExpect(jsonPath("$.businessMessage").value(MensajesRespuesta.CONTENIDO_DEMASIADO_GRANDE));
    }

    @Test
    void acceptConJsonQCeroEs406SinCuerpo() throws Exception {
        mvc.perform(post("/api/v1/auth/validar").contentType(MediaType.APPLICATION_JSON).content("{\"token\":\"x\"}")
                        .header(HttpHeaders.ACCEPT, "application/json;q=0, */*;q=0.1"))
                .andExpect(status().isNotAcceptable()).andExpect(content().string(""));
        mvc.perform(post("/api/v1/auth/validar").contentType(MediaType.APPLICATION_JSON).content("{\"token\":\"x\"}")
                        .header(HttpHeaders.ACCEPT, "application/*;q=0.5, */*;q=0"))
                .andExpect(status().isUnauthorized()).andExpect(content().json("{\"valido\":false}", true));
        mvc.perform(post("/api/v1/auth/validar").contentType(MediaType.APPLICATION_JSON).content("{\"token\":\"x\"}")
                        .header(HttpHeaders.ACCEPT, "text/html"))
                .andExpect(status().isNotAcceptable());
    }

    @Test
    void corsRechazaOrigenNoPermitidoYAgregaEncabezadosDeSeguridad() throws Exception {
        mvc.perform(options("/api/v1/auth/login").header(HttpHeaders.ORIGIN, "https://sitio-no-autorizado.example")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST"))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/v1/auth/validar").contentType(MediaType.APPLICATION_JSON).content("{\"token\":\"x\"}"))
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, org.hamcrest.Matchers.containsString("no-store")))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"));
    }
}
