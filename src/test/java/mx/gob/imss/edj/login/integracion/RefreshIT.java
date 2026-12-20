package mx.gob.imss.edj.login.integracion;

import mx.gob.imss.edj.login.dto.request.SolicitudRefresh;
import mx.gob.imss.edj.login.exception.SesionNoValidaException;
import mx.gob.imss.edj.login.helpers.MensajesAutenticacion;
import mx.gob.imss.edj.login.security.JwtServicio;
import mx.gob.imss.edj.login.service.SesionService;
import mx.gob.imss.edj.login.soporte.DatosPrueba;
import mx.gob.imss.edj.login.soporte.DatosPrueba.UsuarioPrueba;
import mx.gob.imss.edj.login.soporte.IntegracionBase;
import mx.gob.imss.edj.login.soporte.TokensPrueba;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.ResultActions;
import tools.jackson.databind.JsonNode;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class RefreshIT extends IntegracionBase {

    @Autowired
    private SesionService sesionService;

    @Autowired
    private JwtServicio jwt;

    @Test
    void aLos29MinutosRenuevaConRotacionY30y32Completos() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        JsonNode inicial = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE);
        Instant login = ahora();
        reloj.avanzar(Duration.ofMinutes(29));
        JsonNode renovado = renovar(inicial, 1800, 1920);
        assertThat(renovado.get("refreshToken").asString()).isNotEqualTo(inicial.get("refreshToken").asString());

        List<Map<String, Object>> sesiones = datos.sesiones(usuario.id());
        assertThat(sesiones).hasSize(2);
        Map<String, Object> anterior = sesiones.get(0);
        Map<String, Object> nueva = sesiones.get(1);
        assertThat(anterior).containsEntry("des_motivo_revocacion", "ROTACION")
                .containsEntry("ref_usuario_modifica", usuario.cuentaCompleta());
        assertThat(DatosPrueba.instante(anterior.get("stp_revocacion"))).isEqualTo(ahora());
        assertThat(DatosPrueba.instante(anterior.get("stp_ultimo_uso"))).isEqualTo(ahora());
        assertThat(DatosPrueba.instante(anterior.get("stp_expiracion"))).isEqualTo(login.plus(Duration.ofMinutes(32)));
        assertThat(nueva.get("id_sesion_anterior")).isEqualTo(anterior.get("id_sesion"));
        assertThat(nueva.get("stp_revocacion")).isNull();
        assertThat(DatosPrueba.instante(nueva.get("stp_expiracion"))).isEqualTo(ahora().plus(Duration.ofMinutes(32)));
        Map<String, Object> evento = datos.eventos(usuario.id()).getLast();
        assertThat(evento).containsEntry("tip_evento", "REFRESH").containsEntry("id_sesion", nueva.get("id_sesion"))
                .containsEntry("ref_usuario_alta", usuario.cuentaCompleta());
    }

    @Test
    void aLos31MinutosConAccesoVencidoTodaviaRenueva() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        JsonNode inicial = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE);
        reloj.avanzar(Duration.ofMinutes(31));
        validar(inicial.get("tokenAcceso").asString()).andExpect(status().isUnauthorized());
        renovar(inicial, 1800, 1920);
    }

    @Test
    void aLos33MinutosSeRechazaYLaSesionQuedaVencida() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        JsonNode inicial = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE);
        reloj.avanzar(Duration.ofMinutes(33));
        rechazado(refresh(inicial.get("refreshToken").asString()));
        assertThat(datos.sesiones(usuario.id()).getFirst()).containsEntry("des_motivo_revocacion", "VENCIDA")
                .containsEntry("ref_usuario_modifica", "msedj-login");
        assertThat(datos.eventos(usuario.id()).getLast()).containsEntry("tip_evento", "REVOCACION")
                .containsEntry("des_detalle", "VENCIDA").containsEntry("ref_usuario_alta", "msedj-login");
        // Vencida y ya revocada: 401 sin nuevo evento.
        long eventos = datos.totalEventos();
        rechazado(refresh(inicial.get("refreshToken").asString()));
        assertThat(datos.totalEventos()).isEqualTo(eventos);
    }

    @Test
    void reusoDeUnRefreshRotadoRevocaTodaLaCadena() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        JsonNode r1 = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE);
        reloj.avanzar(Duration.ofMinutes(5));
        JsonNode r2 = renovar(r1, 1800, 1920);
        reloj.avanzar(Duration.ofMinutes(5));
        JsonNode r3 = renovar(r2, 1800, 1920);
        reloj.avanzar(Duration.ofMinutes(1));

        rechazado(refresh(r2.get("refreshToken").asString()));
        List<Map<String, Object>> sesiones = datos.sesiones(usuario.id());
        assertThat(sesiones).extracting(s -> s.get("des_motivo_revocacion"))
                .containsExactly("ROTACION", "ROTACION", "REUSO");
        assertThat(sesiones.get(2)).containsEntry("ref_usuario_modifica", "msedj-login");
        assertThat(datos.eventos(usuario.id()).getLast()).containsEntry("tip_evento", "REUSO_TOKEN")
                .containsEntry("des_detalle", "SESIONES_REVOCADAS=1").containsEntry("ref_usuario_alta", "msedj-login");
        rechazado(refresh(r3.get("refreshToken").asString()));
        validar(r3.get("tokenAcceso").asString()).andExpect(status().isUnauthorized());
    }

    @Test
    void conRenovacionesContinuasLaSesionTerminaEnLaDuracionMaxima() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        JsonNode actual = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE);
        for (int i = 1; i <= 22; i++) {
            reloj.avanzar(Duration.ofMinutes(30));
            actual = renovar(actual, 1800, 1920);
        }
        // 11 h 30 min: el refresh (32 min) se recorta al tope de 12 h; el acceso llega justo al tope.
        reloj.avanzar(Duration.ofMinutes(30));
        actual = renovar(actual, 1800, 1800);
        // 11 h 45 min: faltan 15 min para el tope de 12 h; ambos vencimientos se recortan.
        reloj.avanzar(Duration.ofMinutes(15));
        actual = renovar(actual, 900, 900);
        reloj.avanzar(Duration.ofMinutes(15));
        rechazado(refresh(actual.get("refreshToken").asString()));
        assertThat(datos.sesiones(usuario.id()).getLast()).containsEntry("des_motivo_revocacion", "DURACION_MAXIMA");
        assertThat(datos.eventos(usuario.id()).getLast()).containsEntry("tip_evento", "REVOCACION")
                .containsEntry("des_detalle", "DURACION_MAXIMA");
    }

    @Test
    void usuarioDadoDeBajaEntreLoginYRefreshRevocaLaSesion() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        JsonNode inicial = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE);
        datos.darDeBaja(usuario.id());
        rechazado(refresh(inicial.get("refreshToken").asString()));
        assertThat(datos.sesiones(usuario.id()).getFirst()).containsEntry("des_motivo_revocacion", "USUARIO_INACTIVO");
        assertThat(datos.eventos(usuario.id()).getLast()).containsEntry("tip_evento", "REVOCACION")
                .containsEntry("des_detalle", "USUARIO_INACTIVO");
        me(inicial.get("tokenAcceso").asString()).andExpect(status().isUnauthorized());
    }

    @Test
    void dosRefreshSimultaneosConElMismoTokenSoloUnoRota() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        String token = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE).get("refreshToken").asString();
        CountDownLatch salida = new CountDownLatch(1);
        ExecutorService ejecutor = Executors.newFixedThreadPool(2);
        List<Future<Boolean>> resultados = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            resultados.add(ejecutor.submit(() -> {
                salida.await();
                try {
                    sesionService.renovar(token, CONTEXTO);
                    return true;
                } catch (SesionNoValidaException rechazada) {
                    return false;
                }
            }));
        }
        salida.countDown();
        int exitos = 0;
        for (Future<Boolean> resultado : resultados) {
            exitos += resultado.get() ? 1 : 0;
        }
        ejecutor.shutdown();
        assertThat(exitos).isEqualTo(1);
        List<Object> motivos = datos.sesiones(usuario.id()).stream().map(s -> s.get("des_motivo_revocacion")).toList();
        assertThat(motivos).containsExactly("ROTACION", "REUSO");
        assertThat(datos.eventos(usuario.id()).stream().map(e -> e.get("tip_evento")))
                .containsExactly("LOGIN_OK", "REFRESH", "REUSO_TOKEN");
    }

    @Test
    void tokenDesconocidoNoRegistraEventos() throws Exception {
        long antes = datos.totalEventos();
        rechazado(refresh("token-que-no-existe"));
        assertThat(datos.totalEventos()).isEqualTo(antes);
    }

    @Test
    void refreshJwtFirmadoSinSesionTokenDeAccesoOFirmaAlteradaSeRechazanSinEventos() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        JsonNode inicial = loginCorrecto(usuario.matricula(), DatosPrueba.CLAVE);
        long antes = datos.totalEventos();
        rechazado(refresh(jwt.emitirRefresh(usuario.id(), "jti-sin-sesion", ahora(), ahora().plusSeconds(600))));
        rechazado(refresh(inicial.get("tokenAcceso").asString()));
        rechazado(refresh(TokensPrueba.alterarFirma(inicial.get("refreshToken").asString())));
        assertThat(datos.totalEventos()).isEqualTo(antes);
        assertThat(datos.sesiones(usuario.id()).getFirst().get("stp_revocacion")).isNull();
        renovar(inicial, 1800, 1920);
    }

    @Test
    void entradaVaciaODemasiadoLargaEs400() throws Exception {
        refresh("").andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value(400));
        refresh("r".repeat(SolicitudRefresh.MAX_REFRESH + 1)).andExpect(status().isBadRequest());
    }

    private JsonNode renovar(JsonNode anterior, int expiraEn, int refreshExpiraEn) throws Exception {
        return cuerpo(refresh(anterior.get("refreshToken").asString())
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tipo").value("Bearer"))
                .andExpect(jsonPath("$.expiraEn").value(expiraEn))
                .andExpect(jsonPath("$.refreshExpiraEn").value(refreshExpiraEn))
                .andReturn().getResponse().getContentAsString());
    }

    private static void rechazado(ResultActions resultado) throws Exception {
        resultado.andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.businessMessage").value(MensajesAutenticacion.SESION_NO_VALIDA))
                .andExpect(jsonPath("$.code").value(401))
                .andExpect(jsonPath("$.success").value(false));
    }
}
