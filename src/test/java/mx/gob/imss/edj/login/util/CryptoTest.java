package mx.gob.imss.edj.login.util;

import org.junit.jupiter.api.Test;

import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CryptoTest {

    private static final String CLAVE = "Clave.Segura.2031";

    @Test
    void idaYVueltaConFormatoDeCuatroPartesYPrefijo() {
        String hash = Crypto.hashPBKDF2_SHA256(CLAVE, 600_000);
        String[] partes = hash.split("\\$");
        // Regresion del error del original: faltaba el prefijo pbkdf2_sha256 y nada validaba.
        assertThat(partes).hasSize(4);
        assertThat(partes[0]).isEqualTo("pbkdf2_sha256");
        assertThat(partes[1]).isEqualTo("600000");
        assertThat(Base64.getUrlDecoder().decode(partes[2])).hasSize(16);
        assertThat(Base64.getUrlDecoder().decode(partes[3])).hasSize(32);
        assertThat(Crypto.matches(CLAVE, hash)).isTrue();
        assertThat(Crypto.matches("Clave.Segura.2030", hash)).isFalse();
        assertThat(Crypto.hashPBKDF2_SHA256(CLAVE, 600_000)).isNotEqualTo(hash);
    }

    @Test
    void sinIteracionesConserva120000YValida() {
        String hash = Crypto.hashPBKDF2_SHA256(CLAVE);
        assertThat(hash).startsWith("pbkdf2_sha256$120000$");
        assertThat(Crypto.matches(CLAVE, hash)).isTrue();
    }

    @Test
    void valoresNulosOMalFormadosDevuelvenFalseSinExcepcion() {
        String valido = Crypto.hashPBKDF2_SHA256(CLAVE);
        String[] p = valido.split("\\$");
        assertThat(Crypto.matches(null, valido)).isFalse();
        assertThat(Crypto.matches(CLAVE, null)).isFalse();
        assertThat(Crypto.matches(CLAVE, "")).isFalse();
        assertThat(Crypto.matches(CLAVE, p[1] + "$" + p[2] + "$" + p[3])).isFalse();
        assertThat(Crypto.matches(CLAVE, "otro$" + p[1] + "$" + p[2] + "$" + p[3])).isFalse();
        assertThat(Crypto.matches(CLAVE, valido + "$extra")).isFalse();
        assertThat(Crypto.matches(CLAVE, "pbkdf2_sha256$abc$" + p[2] + "$" + p[3])).isFalse();
        assertThat(Crypto.matches(CLAVE, "pbkdf2_sha256$" + p[1] + "$%%%$" + p[3])).isFalse();
        assertThat(Crypto.matches(CLAVE, "pbkdf2_sha256$" + p[1] + "$" + p[2] + "$***")).isFalse();
        assertThat(Crypto.matches(CLAVE, "pbkdf2_sha256$" + p[1] + "$AAAA$" + p[3])).isFalse();
        assertThat(Crypto.matches(CLAVE, "pbkdf2_sha256$" + p[1] + "$" + p[2] + "$AAAA")).isFalse();
        assertThat(Crypto.matches(CLAVE, "{bcrypt}$2a$12$abc")).isFalse();
    }

    @Test
    void iteracionesFueraDeRangoSeRechazan() {
        String[] p = Crypto.hashPBKDF2_SHA256(CLAVE).split("\\$");
        assertThat(Crypto.matches(CLAVE, "pbkdf2_sha256$9999$" + p[2] + "$" + p[3])).isFalse();
        assertThat(Crypto.matches(CLAVE, "pbkdf2_sha256$10000001$" + p[2] + "$" + p[3])).isFalse();
        assertThat(Crypto.matches(CLAVE, "pbkdf2_sha256$-1$" + p[2] + "$" + p[3])).isFalse();
        assertThatThrownBy(() -> Crypto.hashPBKDF2_SHA256(CLAVE, 9_999)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Crypto.hashPBKDF2_SHA256(CLAVE, 10_000_001)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Crypto.hashPBKDF2_SHA256(null)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void lasIteracionesDelHashSeRespetanAlValidar() {
        String hash = Crypto.hashPBKDF2_SHA256(CLAVE, 10_000);
        assertThat(Crypto.matches(CLAVE, hash)).isTrue();
        assertThat(Crypto.matches(CLAVE, hash.replace("$10000$", "$10001$"))).isFalse();
    }
}
