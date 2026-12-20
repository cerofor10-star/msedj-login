package mx.gob.imss.edj.login.integracion;

import mx.gob.imss.edj.login.helpers.MensajesAutenticacion;
import mx.gob.imss.edj.login.soporte.DatosPrueba;
import mx.gob.imss.edj.login.soporte.DatosPrueba.UsuarioPrueba;
import mx.gob.imss.edj.login.soporte.IntegracionBase;
import mx.gob.imss.edj.login.soporte.TokensPrueba;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.ResultActions;
import tools.jackson.databind.JsonNode;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class LogoutIT extends IntegracionBase {

    @Test
    void logoutRevocaElAccesoDejaDeValidarYElRefreshNoRenueva() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        JsonNode tokens = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE);
        String acceso = tokens.get("tokenAcceso").asString();
        reloj.avanzar(Duration.ofMinutes(2));
        logout(acceso).andExpect(status().isNoContent()).andExpect(content().string(""));

        assertThat(datos.sesiones(usuario.id()).getFirst()).containsEntry("des_motivo_revocacion", "LOGOUT")
                .containsEntry("ref_usuario_modifica", usuario.cuentaCompleta());
        assertThat(datos.eventos(usuario.id()).getLast()).containsEntry("tip_evento", "LOGOUT")
                .containsEntry("ref_usuario_alta", usuario.cuentaCompleta());
        validar(acceso).andExpect(status().isUnauthorized());
        me(acceso).andExpect(status().isUnauthorized());
        refresh(tokens.get("refreshToken").asString()).andExpect(status().isUnauthorized());

        // Idempotente: el token sigue firmado y vigente; la sesion ya estaba revocada.
        long eventos = datos.eventos(usuario.id()).stream().filter(e -> "LOGOUT".equals(e.get("tip_evento"))).count();
        logout(acceso).andExpect(status().isNoContent());
        assertThat(datos.eventos(usuario.id()).stream().filter(e -> "LOGOUT".equals(e.get("tip_evento"))).count())
                .isEqualTo(eventos);
    }

    @Test
    void refreshDeLaMismaSesionUDeOtraSeIgnoraYSoloCierraLaDelToken() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        JsonNode primera = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE);
        JsonNode segunda = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE);
        logoutCon(primera.get("tokenAcceso").asString(), segunda.get("refreshToken").asString())
                .andExpect(status().isNoContent());
        validar(segunda.get("tokenAcceso").asString()).andExpect(status().isOk());
        logoutCon(segunda.get("tokenAcceso").asString(), segunda.get("refreshToken").asString())
                .andExpect(status().isNoContent());
        validar(segunda.get("tokenAcceso").asString()).andExpect(status().isUnauthorized());
    }

    @Test
    void sinTokenVencidoOSesionAjenaEs401() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        UsuarioPrueba otro = datos.crearPersonal();
        String acceso = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE).get("tokenAcceso").asString();
        long idSesion = (Long) datos.sesiones(usuario.id()).getFirst().get("id_sesion");
        rechazado(mvc.perform(post("/api/v1/auth/logout")));
        rechazado(logout(TokensPrueba.firmar("msedj-login", otro.id(), idSesion, ahora(), ahora().plusSeconds(60))));
        reloj.avanzar(Duration.ofMinutes(31));
        rechazado(logout(acceso));
        assertThat(datos.sesiones(usuario.id()).getFirst().get("stp_revocacion")).isNull();
        logoutCon(acceso, "").andExpect(status().isBadRequest());
    }

    private ResultActions logoutCon(String acceso, String refreshToken) throws Exception {
        return mvc.perform(post("/api/v1/auth/logout").header(HttpHeaders.AUTHORIZATION, "Bearer " + acceso)
                .contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(new Refresh(refreshToken))));
    }

    private static void rechazado(ResultActions resultado) throws Exception {
        resultado.andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.businessMessage").value(MensajesAutenticacion.SESION_NO_VALIDA))
                .andExpect(jsonPath("$.code").value(401));
    }
}
