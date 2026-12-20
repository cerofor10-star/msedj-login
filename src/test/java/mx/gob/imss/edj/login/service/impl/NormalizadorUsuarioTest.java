package mx.gob.imss.edj.login.service.impl;

import mx.gob.imss.edj.login.config.EdjPropiedades;
import org.junit.jupiter.api.Test;

import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

class NormalizadorUsuarioTest {

    private final NormalizadorUsuario normalizador = new NormalizadorUsuario(new EdjPropiedades(
            new EdjPropiedades.Jwt(Base64.getEncoder().encodeToString(new byte[32]), "msedj-login", 30),
            new EdjPropiedades.Refresh(32), new EdjPropiedades.Sesion(12),
            new EdjPropiedades.Autenticacion("base-datos", " METRO ", 120_000, 5, 15), new EdjPropiedades.Http(1), null));

    @Test
    void matriculaSoloTrimYCuentaConDominioEnMinusculasSinEspacios() {
        UsuarioCapturado capturado = normalizador.normalizar("  Imss\\Moises .Mejia ");
        assertThat(capturado.matricula()).isEqualTo("Imss\\Moises .Mejia");
        assertThat(capturado.dominio()).isEqualTo("imss");
        assertThat(capturado.cuenta()).isEqualTo("moises.mejia");
        assertThat(capturado.cuentaCompleta()).isEqualTo("imss\\moises.mejia");
    }

    @Test
    void sinDominioUsaElDominioPorOmision() {
        UsuarioCapturado capturado = normalizador.normalizar(" DEMO00001 ");
        assertThat(capturado.matricula()).isEqualTo("DEMO00001");
        assertThat(capturado.cuentaCompleta()).isEqualTo("metro\\demo00001");
    }

    @Test
    void separaPorLaPrimeraDiagonalInvertida() {
        UsuarioCapturado capturado = normalizador.normalizar("a\\b\\c");
        assertThat(capturado.dominio()).isEqualTo("a");
        assertThat(capturado.cuenta()).isEqualTo("b\\c");
        assertThat(normalizador.normalizar("\\cuenta").dominio()).isEmpty();
    }
}
