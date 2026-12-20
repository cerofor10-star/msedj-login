package mx.gob.imss.edj.login.soporte;

import mx.gob.imss.edj.login.service.ContextoSolicitud;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Base de las pruebas de integracion contra PostgreSQL local (edj_login_pruebas). El secreto JWT se genera al
 * azar en cada ejecucion; ningun secreto queda en el repositorio.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(IntegracionBase.RelojConfigPruebas.class)
public abstract class IntegracionBase {

    public static final String SECRETO_JWT = secretoAleatorio();
    protected static final ContextoSolicitud CONTEXTO = ContextoSolicitud.de("127.0.0.1", "prueba-integracion");

    @Autowired
    protected MockMvc mvc;
    @Autowired
    protected JdbcTemplate jdbc;
    @Autowired
    protected JsonMapper json;

    protected final RelojPruebas reloj = RelojPruebas.GLOBAL;
    protected DatosPrueba datos;

    @DynamicPropertySource
    static void baseDePruebas(DynamicPropertyRegistry registro) {
        BaseDatosPruebas.asegurarCreada();
        registro.add("spring.datasource.url", () -> BaseDatosPruebas.URL_PRUEBAS);
        registro.add("spring.datasource.username", () -> BaseDatosPruebas.USUARIO);
        registro.add("spring.datasource.password", BaseDatosPruebas::contrasena);
        registro.add("edj.jwt.secreto", () -> SECRETO_JWT);
    }

    @TestConfiguration(proxyBeanMethods = false)
    static class RelojConfigPruebas {
        @Bean
        @Primary
        Clock relojPruebas() {
            return RelojPruebas.GLOBAL;
        }
    }

    @BeforeEach
    void escenarioNuevo() {
        datos = new DatosPrueba(jdbc);
        reloj.nuevoEscenario();
    }

    protected Instant ahora() {
        return reloj.instant();
    }

    protected ResultActions login(String usuario, String contrasena) throws Exception {
        return mvc.perform(post("/api/v1/auth/login").contentType(MediaType.APPLICATION_JSON)
                .header(HttpHeaders.USER_AGENT, "prueba-integracion")
                .content(json.writeValueAsString(new Credenciales(usuario, contrasena))));
    }

    protected JsonNode loginCorrecto(String usuario, String contrasena) throws Exception {
        return cuerpo(login(usuario, contrasena).andReturn().getResponse().getContentAsString());
    }

    protected ResultActions refresh(String refreshToken) throws Exception {
        return mvc.perform(post("/api/v1/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(new Refresh(refreshToken))));
    }

    protected ResultActions validar(String token) throws Exception {
        return mvc.perform(post("/api/v1/auth/validar").contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(new Token(token))));
    }

    protected ResultActions me(String token) throws Exception {
        return mvc.perform(get("/api/v1/auth/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + token));
    }

    protected ResultActions logout(String token) throws Exception {
        return mvc.perform(post("/api/v1/auth/logout").header(HttpHeaders.AUTHORIZATION, "Bearer " + token));
    }

    protected JsonNode cuerpo(String texto) {
        return json.readTree(texto);
    }

    public record Credenciales(String usuario, String contrasena) {
    }

    public record Refresh(String refreshToken) {
    }

    public record Token(String token) {
    }

    private static String secretoAleatorio() {
        byte[] bytes = new byte[48];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }
}
