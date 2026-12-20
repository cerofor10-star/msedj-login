package mx.gob.imss.edj.login.integracion;

import mx.gob.imss.edj.login.helpers.MensajesAutenticacion;
import mx.gob.imss.edj.login.soporte.DatosPrueba;
import mx.gob.imss.edj.login.soporte.DatosPrueba.UsuarioPrueba;
import mx.gob.imss.edj.login.soporte.IntegracionBase;
import mx.gob.imss.edj.login.soporte.TokensPrueba;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.test.web.servlet.ResultActions;
import tools.jackson.databind.JsonNode;

import java.time.Duration;
import java.time.ZoneId;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class ValidarMeIT extends IntegracionBase {

    @Test
    void tokenValidoDevuelveLosDatosEnValidarYMeSinEscribirEnLaBase() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        String token = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE).get("tokenAcceso").asString();
        String expiraEl = ahora().plus(Duration.ofMinutes(30)).atZone(ZoneId.of("America/Mexico_City"))
                .toOffsetDateTime().toString();
        long eventos = datos.totalEventos();
        List<Map<String, Object>> sesiones = datos.sesiones(usuario.id());
        reloj.avanzar(Duration.ofMinutes(10));
        for (ResultActions resultado : List.of(validar(token), me(token))) {
            resultado.andExpect(status().isOk())
                    .andExpect(jsonPath("$.valido").value(true))
                    .andExpect(jsonPath("$.idUsuario").value(usuario.id()))
                    .andExpect(jsonPath("$.cuenta").value(usuario.cuentaCompleta()))
                    .andExpect(jsonPath("$.nombre").value("Usuario de prueba " + usuario.cuenta().substring(4)))
                    .andExpect(jsonPath("$.idOoad").isNumber())
                    .andExpect(jsonPath("$.roles[0]").value("OPERATIVO"))
                    .andExpect(jsonPath("$.ambitoNacional").value(false))
                    .andExpect(jsonPath("$.expiraEl").value(expiraEl));
        }
        assertThat(datos.totalEventos()).isEqualTo(eventos);
        assertThat(datos.sesiones(usuario.id())).isEqualTo(sesiones);
    }

    @Test
    void tokenVencidoAlMinuto31() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        String token = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE).get("tokenAcceso").asString();
        reloj.avanzar(Duration.ofMinutes(31));
        noValido(token);
    }

    @Test
    void firmaAlteradaOtroEmisorUOtraClaveSeRechazan() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        String token = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE).get("tokenAcceso").asString();
        long idSesion = (Long) datos.sesiones(usuario.id()).getFirst().get("id_sesion");
        noValido(TokensPrueba.alterarFirma(token));
        noValido(TokensPrueba.firmar("otro-emisor", usuario.id(), idSesion, ahora(), ahora().plusSeconds(600)));
        noValido(TokensPrueba.firmar(new byte[32], "msedj-login", usuario.id(), idSesion, ahora(), ahora().plusSeconds(600)));
        noValido("no.es.un.jwt");
        // Control: el mismo token fabricado con la clave y el emisor correctos si valida.
        validar(TokensPrueba.firmar("msedj-login", usuario.id(), idSesion, ahora(), ahora().plusSeconds(600)))
                .andExpect(status().isOk());
    }

    @Test
    void sesionInexistenteDeOtroUsuarioOVencidaSeRechaza() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        UsuarioPrueba otro = datos.crearPersonal();
        loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE);
        long idSesion = (Long) datos.sesiones(usuario.id()).getFirst().get("id_sesion");
        noValido(TokensPrueba.firmar("msedj-login", usuario.id(), Long.MAX_VALUE, ahora(), ahora().plusSeconds(600)));
        noValido(TokensPrueba.firmar("msedj-login", otro.id(), idSesion, ahora(), ahora().plusSeconds(600)));
        // JWT vigente cuya sesion (32 min) ya vencio.
        String largo = TokensPrueba.firmar("msedj-login", usuario.id(), idSesion, ahora(), ahora().plus(Duration.ofHours(2)));
        reloj.avanzar(Duration.ofMinutes(40));
        noValido(largo);
    }

    @Test
    void sesionRevocadaPorRotacionOLogoutYUsuarioInactivo() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        JsonNode inicial = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE);
        JsonNode renovado = cuerpo(refresh(inicial.get("refreshToken").asString()).andReturn().getResponse().getContentAsString());
        // El acceso anterior apunta a la sesion rotada (revocada): deja de validar.
        noValido(inicial.get("tokenAcceso").asString());
        validar(renovado.get("tokenAcceso").asString()).andExpect(status().isOk());
        datos.darDeBaja(usuario.id());
        noValido(renovado.get("tokenAcceso").asString());
    }

    @Test
    void meSinBearerOEsquemaDistinto() throws Exception {
        mvc.perform(get("/api/v1/auth/me")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.businessMessage").value(MensajesAutenticacion.SESION_NO_VALIDA));
        mvc.perform(get("/api/v1/auth/me").header(HttpHeaders.AUTHORIZATION, "Basic abc"))
                .andExpect(status().isUnauthorized());
        validar("").andExpect(status().isBadRequest());
        validar("t".repeat(4097)).andExpect(status().isBadRequest());
    }

    private void noValido(String token) throws Exception {
        validar(token).andExpect(status().isUnauthorized()).andExpect(content().json("{\"valido\":false}", true));
        me(token).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.businessMessage").value(MensajesAutenticacion.SESION_NO_VALIDA))
                .andExpect(jsonPath("$.code").value(401));
    }
}
