package mx.gob.imss.edj.login.security;

import mx.gob.imss.edj.login.util.Crypto;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CodificadorContrasenasTest {

    private static final String CLAVE = "Clave.Segura.2031";
    private final CodificadorContrasenas codificador = new CodificadorContrasenas(120_000);

    @Test
    void encodeGeneraPbkdf2InstitucionalSinPrefijoDeId() {
        String hash = codificador.encode(CLAVE);
        assertThat(hash).startsWith("pbkdf2_sha256$120000$");
        assertThat(codificador.matches(CLAVE, hash)).isTrue();
        assertThat(Crypto.matches(CLAVE, hash)).isTrue();
    }

    @Test
    void despachaBcryptHeredadoYPbkdf2SinId() {
        String bcrypt = "{bcrypt}" + new BCryptPasswordEncoder(4).encode(CLAVE);
        String pbkdf2 = Crypto.hashPBKDF2_SHA256(CLAVE);
        assertThat(codificador.matches(CLAVE, bcrypt)).isTrue();
        assertThat(codificador.matches("Otra", bcrypt)).isFalse();
        assertThat(codificador.matches(CLAVE, pbkdf2)).isTrue();
        assertThat(codificador.matches("Otra", pbkdf2)).isFalse();
    }

    @Test
    void formatosDesconocidosYNulosSonInvalidosSinExcepcion() {
        assertThat(codificador.matches(CLAVE, "{sha256}abc")).isFalse();
        assertThat(codificador.matches(CLAVE, "$2a$12$sinPrefijoDeAlgoritmo")).isFalse();
        assertThat(codificador.matches(CLAVE, "{bcrypt}no-es-bcrypt")).isFalse();
        assertThat(codificador.matches(CLAVE, "texto-plano")).isFalse();
        assertThat(codificador.matches(CLAVE, null)).isFalse();
        assertThat(codificador.matches(null, Crypto.hashPBKDF2_SHA256(CLAVE))).isFalse();
    }

    @Test
    void bcryptConMasDe72BytesEsInvalidoSinExcepcion() {
        String larga = "a".repeat(73);
        String bcrypt = "{bcrypt}" + new BCryptPasswordEncoder(4).encode("a".repeat(72));
        assertThat(codificador.matches(larga, bcrypt)).isFalse();
        assertThat(codificador.matches("a".repeat(72), bcrypt)).isTrue();
        assertThatThrownBy(() -> new CodificadorContrasenas.BCryptAcotado().encode(CLAVE))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void adaptadorPbkdf2() {
        Pbkdf2Institucional adaptador = new Pbkdf2Institucional(10_000);
        String hash = adaptador.encode(CLAVE);
        assertThat(hash).startsWith("pbkdf2_sha256$10000$");
        assertThat(adaptador.matches(CLAVE, hash)).isTrue();
        assertThat(adaptador.matches(null, hash)).isFalse();
        assertThat(adaptador.matches("x", "malformado")).isFalse();
    }
}
