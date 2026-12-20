package mx.gob.imss.edj.login.dto;

import mx.gob.imss.edj.login.dto.request.SolicitudLogin;
import mx.gob.imss.edj.login.dto.request.SolicitudLogout;
import mx.gob.imss.edj.login.dto.request.SolicitudRefresh;
import mx.gob.imss.edj.login.dto.request.SolicitudValidar;
import mx.gob.imss.edj.login.dto.response.RespuestaToken;
import mx.gob.imss.edj.login.dto.response.RespuestaValidacion;
import mx.gob.imss.edj.login.entity.Sesion;
import mx.gob.imss.edj.login.soporte.Entidades;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

/** Ningun toString (logs, depuracion) ni JSON de error expone contrasenas, hashes o tokens. */
class ContratosSinSecretosTest {

    @Test
    void toStringOcultaCredencialesYTokens() {
        assertThat(new SolicitudLogin("DEMO00001", "Secreta.1")).hasToString("SolicitudLogin[usuario=***, contrasena=***]");
        assertThat(new SolicitudRefresh("tok-refresh").toString()).doesNotContain("tok-refresh");
        assertThat(new SolicitudValidar("tok-acceso").toString()).doesNotContain("tok-acceso");
        assertThat(new SolicitudLogout("tok-refresh").toString()).doesNotContain("tok-refresh");
        assertThat(new RespuestaToken("tok-acceso", "Bearer", 1800, "tok-refresh", 1920).toString())
                .doesNotContain("tok-acceso", "tok-refresh").contains("1800", "1920");
        assertThat(Entidades.usuario(5, "PERSONAL", true, "{bcrypt}hash-secreto")).hasToString("Usuario[id=5]");
        Sesion sesion = Sesion.nueva(5L, "a".repeat(64), Instant.EPOCH, Instant.EPOCH.plusSeconds(60), null, "127.0.0.1",
                "agente", "metro\\x");
        assertThat(sesion.toString()).doesNotContain("aaaa");
        assertThat(sesion.revocada()).isFalse();
    }

    @Test
    void validacionNoValidaSerializaSoloValidoFalse() {
        assertThat(JsonMapper.builder().build().writeValueAsString(RespuestaValidacion.noValido())).isEqualTo("{\"valido\":false}");
    }
}
