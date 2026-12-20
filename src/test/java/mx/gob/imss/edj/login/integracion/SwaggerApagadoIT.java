package mx.gob.imss.edj.login.integracion;

import mx.gob.imss.edj.login.soporte.IntegracionBase;
import org.junit.jupiter.api.Test;
import org.springframework.test.context.TestPropertySource;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** DOCS=false y SWAGGER=false apagan OpenAPI y Swagger UI. */
@TestPropertySource(properties = {"springdoc.api-docs.enabled=false", "springdoc.swagger-ui.enabled=false"})
class SwaggerApagadoIT extends IntegracionBase {

    @Test
    void documentacionApagadaResponde404() throws Exception {
        mvc.perform(get("/v3/api-docs")).andExpect(status().isNotFound());
        mvc.perform(get("/swagger-ui/index.html")).andExpect(status().isNotFound());
    }
}
