package mx.gob.imss.edj.login.util;

import mx.gob.imss.edj.login.service.ContextoSolicitud;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

class UtilidadesTest {

    @Test
    void direccionIpSoloAceptaLiteralesSinResolverNombres() {
        assertThat(DireccionIp.normalizar("127.0.0.1")).isEqualTo("127.0.0.1");
        assertThat(DireccionIp.normalizar("255.255.255.255")).isEqualTo("255.255.255.255");
        assertThat(DireccionIp.normalizar("0:0:0:0:0:0:0:1")).isEqualTo("0:0:0:0:0:0:0:1");
        assertThat(DireccionIp.normalizar("::1")).isEqualTo("0:0:0:0:0:0:0:1");
        assertThat(DireccionIp.normalizar("::ffff:10.0.0.1")).isEqualTo("10.0.0.1");
        assertThat(DireccionIp.normalizar(null)).isNull();
        assertThat(DireccionIp.normalizar("1".repeat(46))).isNull();
        assertThat(DireccionIp.normalizar("256.1.1.1")).isNull();
        assertThat(DireccionIp.normalizar("localhost")).isNull();
        assertThat(DireccionIp.normalizar("1:2")).isNull();
        assertThat(DireccionIp.normalizar(".:")).isNull();
    }

    @Test
    void contextoTruncaElAgenteA500() {
        ContextoSolicitud contexto = ContextoSolicitud.de("10.1.2.3", "a".repeat(600));
        assertThat(contexto.ip()).isEqualTo("10.1.2.3");
        assertThat(contexto.agenteUsuario()).hasSize(500);
        assertThat(ContextoSolicitud.de("x", null)).isEqualTo(new ContextoSolicitud(null, null));
        assertThat(Textos.truncar("abc", 3)).isEqualTo("abc");
        assertThat(Textos.truncar("abcd", 3)).isEqualTo("abc");
    }

    @Test
    void relojConPrecisionDeMicrosegundos() {
        Reloj reloj = new Reloj(Clock.fixed(Instant.parse("2031-01-01T00:00:00.123456789Z"), ZoneOffset.UTC));
        assertThat(reloj.ahora()).isEqualTo(Instant.parse("2031-01-01T00:00:00.123456Z"));
    }
}
