package mx.gob.imss.edj.login.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Documentacion OpenAPI. Se prende o apaga con DOCS y SWAGGER (springdoc.api-docs.enabled / swagger-ui.enabled). */
@Configuration(proxyBeanMethods = false)
public class OpenApiConfig {

    public static final String ESQUEMA_BEARER = "bearer-jwt";

    @Bean
    public OpenAPI openApi() {
        return new OpenAPI()
                .info(new Info().title("msedj-login").version("v1")
                        .description("Autenticacion del portal juridico EDJ: login, renovacion, validacion y cierre de sesion con JWT"))
                .components(new Components().addSecuritySchemes(ESQUEMA_BEARER,
                        new SecurityScheme().type(SecurityScheme.Type.HTTP).scheme("bearer").bearerFormat("JWT")));
    }
}
