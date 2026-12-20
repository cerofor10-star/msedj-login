package mx.gob.imss.edj.login.config;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.ConfigDataApplicationContextInitializer;
import org.springframework.context.annotation.Configuration;

import java.security.SecureRandom;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

/** Carga el application.yml real: vigencias respetadas y arranque bloqueado por configuracion incoherente. */
class ConfiguracionArranqueTest {

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(EdjPropiedades.class)
    static class SoloPropiedades {
    }

    private final ApplicationContextRunner contexto = new ApplicationContextRunner()
            .withInitializer(new ConfigDataApplicationContextInitializer())
            .withUserConfiguration(SoloPropiedades.class)
            .withPropertyValues("edj.jwt.secreto=" + secreto());

    private static String secreto() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    @Test
    void lasVigenciasYLimitesSonLosDelYml() {
        contexto.run(ctx -> {
            EdjPropiedades p = ctx.getBean(EdjPropiedades.class);
            assertThat(p.jwt().expiracionMinutos()).isEqualTo(30);
            assertThat(p.jwt().emisor()).isEqualTo("msedj-login");
            assertThat(p.refresh().expiracionMinutos()).isEqualTo(32);
            assertThat(p.sesion().duracionMaximaHoras()).isEqualTo(12);
            assertThat(p.autenticacion().tipo()).isEqualTo("base-datos");
            assertThat(p.autenticacion().dominioPorOmision()).isEqualTo("metro");
            assertThat(p.autenticacion().pbkdf2Iteraciones()).isEqualTo(600_000);
            assertThat(p.autenticacion().intentosMaximos()).isEqualTo(5);
            assertThat(p.autenticacion().ventanaBloqueoMinutos()).isEqualTo(15);
            assertThat(p.http().maxCuerpoBytes()).isEqualTo(16384);
            assertThat(p.cors().origenesPermitidos()).containsExactly("http://localhost:4200", "http://localhost:5173");
        });
    }

    @Test
    void noArrancaSiElRefreshNoSuperaAlAcceso() {
        contexto.withPropertyValues("edj.refresh.expiracion-minutos=30").run(ctx -> {
            assertThat(ctx).hasFailed();
            assertThat(ctx.getStartupFailure()).rootCause()
                    .hasMessageContaining("edj.refresh.expiracion-minutos (30) debe ser mayor que edj.jwt.expiracion-minutos (30)");
        });
    }

    @Test
    void noArrancaConSecretoCorto() {
        contexto.withPropertyValues("edj.jwt.secreto=" + Base64.getEncoder().encodeToString(new byte[16])).run(ctx ->
                assertThat(ctx.getStartupFailure()).rootCause().hasMessageContaining("al menos 256 bits"));
    }
}
