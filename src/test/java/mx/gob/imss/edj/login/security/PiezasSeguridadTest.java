package mx.gob.imss.edj.login.security;

import mx.gob.imss.edj.login.config.EdjPropiedades;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class PiezasSeguridadTest {

    @Test
    void refreshTokenDe256BitsEnBase64UrlYHashSha256Hex() {
        GeneradorRefreshToken generador = new GeneradorRefreshToken();
        Set<String> generados = new HashSet<>();
        for (int i = 0; i < 50; i++) {
            String token = generador.generar();
            assertThat(token).matches("^[A-Za-z0-9_-]{43}$");
            assertThat(Base64.getUrlDecoder().decode(token)).hasSize(32);
            generados.add(token);
        }
        assertThat(generados).hasSize(50);
        // Vector conocido de SHA-256("abc").
        assertThat(GeneradorRefreshToken.hash("abc"))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").matches("^[0-9a-f]{64}$");
        assertThat(GeneradorRefreshToken.mismoHash(GeneradorRefreshToken.hash("x"), GeneradorRefreshToken.hash("x"))).isTrue();
        assertThat(GeneradorRefreshToken.mismoHash(GeneradorRefreshToken.hash("x"), GeneradorRefreshToken.hash("y"))).isFalse();
    }

    @Test
    void vigencias30y32ConRecorteAlTopeDe12Horas() {
        PoliticaVigencias politica = new PoliticaVigencias(new EdjPropiedades(
                new EdjPropiedades.Jwt(Base64.getEncoder().encodeToString(new byte[32]), "msedj-login", 30),
                new EdjPropiedades.Refresh(32), new EdjPropiedades.Sesion(12),
                new EdjPropiedades.Autenticacion("base-datos", "metro", 120_000, 5, 15), new EdjPropiedades.Http(1), null));
        Instant login = Instant.parse("2031-01-01T08:00:00Z");
        Instant tope = politica.tope(login);
        assertThat(tope).isEqualTo(login.plus(Duration.ofHours(12)));
        Instant temprano = login.plus(Duration.ofHours(1));
        assertThat(politica.expiracionAcceso(temprano, tope)).isEqualTo(temprano.plus(Duration.ofMinutes(30)));
        assertThat(politica.expiracionRefresh(temprano, tope)).isEqualTo(temprano.plus(Duration.ofMinutes(32)));
        Instant tarde = tope.minus(Duration.ofMinutes(10));
        assertThat(politica.expiracionAcceso(tarde, tope)).isEqualTo(tope);
        assertThat(politica.expiracionRefresh(tarde, tope)).isEqualTo(tope);
        assertThat(PoliticaVigencias.segundosEntre(temprano, temprano.plus(Duration.ofMinutes(32)))).isEqualTo(1920);
    }

    @Test
    void extractorBearer() {
        assertThat(ExtractorBearer.extraer("Bearer abc")).contains("abc");
        assertThat(ExtractorBearer.extraer("bearer   abc  ")).contains("abc");
        assertThat(ExtractorBearer.extraer(null)).isEmpty();
        assertThat(ExtractorBearer.extraer("Basic abc")).isEmpty();
        assertThat(ExtractorBearer.extraer("Bearer")).isEmpty();
        assertThat(ExtractorBearer.extraer("Bearer    ")).isEmpty();
        assertThat(ExtractorBearer.extraer("Bearer " + "a".repeat(4096))).isPresent();
        assertThat(ExtractorBearer.extraer("Bearer " + "a".repeat(4097))).isEmpty();
    }
}
