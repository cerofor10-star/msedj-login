package mx.gob.imss.edj.login.service.impl;

import mx.gob.imss.edj.login.security.CodificadorContrasenas;
import mx.gob.imss.edj.login.soporte.Entidades;
import mx.gob.imss.edj.login.util.Crypto;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

class ValidadorCredencialesBaseDatosTest {

    private static final String CLAVE = "Clave.Segura.2031";

    @Test
    void validaContraElHashDelUsuarioYUsaElHashFicticioPbkdf2SiNoHayCredencial() {
        PasswordEncoder codificador = spy(new CodificadorContrasenas(120_000));
        ValidadorCredencialesBaseDatos validador = new ValidadorCredencialesBaseDatos(codificador);
        String hash = Crypto.hashPBKDF2_SHA256(CLAVE, 10_000);

        assertThat(validador.validar(Entidades.usuario(1, "PERSONAL", true, hash), CLAVE)).isTrue();
        assertThat(validador.validar(Entidades.usuario(1, "PERSONAL", true, hash), "Otra")).isFalse();
        assertThat(validador.validar(Entidades.usuario(1, "PERSONAL", true, "{xyz}desconocido"), CLAVE)).isFalse();
        assertThat(validador.validar(null, CLAVE)).isFalse();
        assertThat(validador.validar(Entidades.usuario(1, "PERSONAL", true, null), CLAVE)).isFalse();
        assertThat(validador.validar(Entidades.usuario(1, "PERSONAL", true, " "), CLAVE)).isFalse();
        validador.igualarTiempo(CLAVE);
        // Hash ficticio PBKDF2 con las iteraciones configuradas: 3 casos sin credencial + igualarTiempo.
        verify(codificador, times(4)).matches(eq(CLAVE), startsWith("pbkdf2_sha256$120000$"));
    }
}
