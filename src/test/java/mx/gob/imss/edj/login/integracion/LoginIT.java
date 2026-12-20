package mx.gob.imss.edj.login.integracion;

import mx.gob.imss.edj.login.dto.request.SolicitudLogin;
import mx.gob.imss.edj.login.exception.CredencialesInvalidasException;
import mx.gob.imss.edj.login.helpers.MensajesAutenticacion;
import mx.gob.imss.edj.login.security.DatosTokenAcceso;
import mx.gob.imss.edj.login.security.GeneradorRefreshToken;
import mx.gob.imss.edj.login.security.JwtServicio;
import mx.gob.imss.edj.login.service.AutenticacionService;
import mx.gob.imss.edj.login.soporte.DatosPrueba;
import mx.gob.imss.edj.login.soporte.DatosPrueba.UsuarioPrueba;
import mx.gob.imss.edj.login.soporte.IntegracionBase;
import mx.gob.imss.edj.login.util.Crypto;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.ResultActions;
import tools.jackson.databind.JsonNode;

import java.time.Duration;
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

class LoginIT extends IntegracionBase {

    @Autowired
    private JwtServicio jwt;
    @Autowired
    private AutenticacionService autenticacion;

    @Test
    void loginConMatriculaDemoEmiteTokensConVigencias30y32YClaimsSinDatosSensibles() throws Exception {
        JsonNode respuesta = cuerpo(login("  DEMO00001 ", DatosPrueba.CLAVE_DEMO)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tipo").value("Bearer"))
                .andExpect(jsonPath("$.expiraEn").value(1800))
                .andExpect(jsonPath("$.refreshExpiraEn").value(1920))
                .andReturn().getResponse().getContentAsString());
        DatosTokenAcceso claims = jwt.verificar(respuesta.get("tokenAcceso").asString()).orElseThrow();
        assertThat(claims.cuenta()).isEqualTo("metro\\admin.demo");
        assertThat(claims.roles()).contains("ADMIN");
        assertThat(claims.ambitoNacional()).isTrue();
        assertThat(claims.expira()).isEqualTo(ahora().plus(Duration.ofMinutes(30)));
        String payload = new String(java.util.Base64.getUrlDecoder()
                .decode(respuesta.get("tokenAcceso").asString().split("\\.")[1]));
        assertThat(payload).contains("\"iss\":\"msedj-login\"", "\"jti\"", "\"sid\"", "\"idOoad\"")
                .doesNotContain("DEMO00001", "password", "bcrypt", DatosPrueba.CLAVE_DEMO);

        long idUsuario = datos.idUsuario("metro", "admin.demo");
        Map<String, Object> sesion = datos.sesiones(idUsuario).getLast();
        String refresh = respuesta.get("refreshToken").asString();
        assertThat(refresh.split("\\.")).hasSize(3);
        assertThat(jwt.verificarRefresh(refresh)).contains(idUsuario);
        String payloadRefresh = new String(java.util.Base64.getUrlDecoder().decode(refresh.split("\\.")[1]));
        assertThat(payloadRefresh).contains("\"iss\":\"msedj-login\"", "\"jti\"", "\"tipo\":\"refresh\"")
                .doesNotContain("\"sid\"", "\"roles\"", "DEMO00001", DatosPrueba.CLAVE_DEMO);
        assertThat(jwt.verificar(refresh)).isEmpty();
        assertThat(sesion.get("des_hash_refresh_token")).isEqualTo(GeneradorRefreshToken.hash(refresh))
                .isNotEqualTo(refresh);
        assertThat(DatosPrueba.instante(sesion.get("stp_emision"))).isEqualTo(ahora());
        assertThat(DatosPrueba.instante(sesion.get("stp_expiracion"))).isEqualTo(ahora().plus(Duration.ofMinutes(32)));
        assertThat(sesion.get("ip")).isEqualTo("127.0.0.1");
        assertThat(sesion.get("ref_usuario_alta")).isEqualTo("metro\\admin.demo");
        Map<String, Object> evento = datos.eventos(idUsuario).getLast();
        assertThat(evento.get("tip_evento")).isEqualTo("LOGIN_OK");
        assertThat(evento.get("ref_usuario_alta")).isEqualTo("metro\\admin.demo");
        assertThat(evento.get("des_agente_usuario")).isEqualTo("prueba-integracion");
        assertThat(DatosPrueba.instante(evento.get("stp_evento"))).isEqualTo(ahora());
    }

    @Test
    void loginConDominioYCuentaSeNormalizaAMinusculasSinEspacios() throws Exception {
        JsonNode respuesta = cuerpo(login(" METRO\\Operativo .Demo ", DatosPrueba.CLAVE_DEMO)
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        DatosTokenAcceso claims = jwt.verificar(respuesta.get("tokenAcceso").asString()).orElseThrow();
        assertThat(claims.cuenta()).isEqualTo("metro\\operativo.demo");
        assertThat(claims.roles()).containsExactly("OPERATIVO");
        assertThat(claims.ambitoNacional()).isFalse();
    }

    @Test
    void loginConCuentaSinDominioUsaMetro() throws Exception {
        login("operativo.demo", DatosPrueba.CLAVE_DEMO).andExpect(status().isOk());
    }

    @Test
    void loginConHashPbkdf2RegistradoPorUpdate() throws Exception {
        UsuarioPrueba usuario = datos.crearUsuario("PERSONAL", null);
        datos.fijarHash(usuario.id(), Crypto.hashPBKDF2_SHA256("Otra.Clave.Pbkdf2", 600_000));
        login(usuario.cuentaCompleta(), "Otra.Clave.Pbkdf2").andExpect(status().isOk());
        login(usuario.matricula(), "Otra.Clave.Pbkdf2").andExpect(status().isOk());
    }

    @Test
    void matriculaSeComparaExactaSinCambiarMayusculas() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        rechazado(login(usuario.matricula().toLowerCase(), DatosPrueba.CLAVE));
        assertThat(datos.eventosPorCuenta("metro\\" + usuario.matricula().toLowerCase()).getLast())
                .containsEntry("des_detalle", "NO_REGISTRADO");
    }

    @Test
    void contrasenaIncorrectaRegistraLoginFallidoConMensajeGenerico() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        String cuerpo = rechazado(login(usuario.matricula(), "Incorrecta.1"));
        assertThat(cuerpo).doesNotContain("Incorrecta.1", usuario.matricula());
        Map<String, Object> evento = datos.eventos(usuario.id()).getLast();
        assertThat(evento).containsEntry("tip_evento", "LOGIN_FALLIDO").containsEntry("des_detalle", "CONTRASENA_INCORRECTA")
                .containsEntry("des_cuenta_intentada", usuario.cuentaCompleta())
                .containsEntry("ref_usuario_alta", usuario.cuentaCompleta());
        assertThat(evento.get("id_sesion")).isNull();
        assertThat(datos.sesiones(usuario.id())).isEmpty();
    }

    @Test
    void cuentaInexistenteRegistraNoRegistradoConActorDelServicio() throws Exception {
        String larga = "metro\\" + "x".repeat(93);
        rechazado(login("No.Existe", "Cualquiera.1"));
        rechazado(login(larga, "Cualquiera.1"));
        assertThat(datos.eventosPorCuenta("metro\\no.existe").getLast())
                .containsEntry("des_detalle", "NO_REGISTRADO").containsEntry("ref_usuario_alta", "msedj-login");
        assertThat(datos.eventosPorCuenta("metro\\no.existe").getLast().get("id_usuario")).isNull();
        assertThat(datos.eventosPorCuenta(larga)).isNotEmpty();
    }

    @Test
    void usuarioInactivoSinContrasenaYCuentasNoPersonalesSeRechazanConSuCausa() throws Exception {
        UsuarioPrueba inactivo = datos.crearPersonal();
        datos.darDeBaja(inactivo.id());
        UsuarioPrueba sinContrasena = datos.crearUsuario("PERSONAL", null);
        UsuarioPrueba servicio = datos.crearUsuario("SERVICIO", DatosPrueba.HASH_CLAVE);

        rechazado(login(inactivo.matricula(), DatosPrueba.CLAVE));
        rechazado(login(sinContrasena.cuentaCompleta(), DatosPrueba.CLAVE));
        rechazado(login(servicio.cuentaCompleta(), DatosPrueba.CLAVE));
        rechazado(login("local\\sistema", "x"));
        rechazado(login("local\\agente.ia", "x"));

        assertThat(datos.eventos(inactivo.id()).getLast()).containsEntry("des_detalle", "INACTIVO");
        assertThat(datos.eventos(sinContrasena.id()).getLast()).containsEntry("des_detalle", "SIN_CONTRASENA");
        assertThat(datos.eventos(servicio.id()).getLast()).containsEntry("des_detalle", "TIPO_CUENTA");
        assertThat(datos.eventos(datos.idUsuario("local", "sistema")).getLast()).containsEntry("des_detalle", "TIPO_CUENTA");
        assertThat(datos.eventos(datos.idUsuario("local", "agente.ia")).getLast()).containsEntry("des_detalle", "TIPO_CUENTA");
    }

    @Test
    void alQuintoFalloSeBloqueaDuranteLaVentanaYAlSalirVuelveAEntrar() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        for (int i = 0; i < 5; i++) {
            rechazado(login(usuario.matricula(), "Mala." + i));
            reloj.avanzar(Duration.ofMinutes(1));
        }
        rechazado(login(usuario.matricula(), DatosPrueba.CLAVE));
        assertThat(datos.eventos(usuario.id()).getLast()).containsEntry("des_detalle", "BLOQUEADO");
        reloj.avanzar(Duration.ofMinutes(9));
        rechazado(login(usuario.matricula(), DatosPrueba.CLAVE));
        assertThat(datos.eventos(usuario.id()).getLast()).containsEntry("des_detalle", "BLOQUEADO");
        // Minuto 20, ventana (5, 20]: los fallos de los minutos 0..5 ya salieron; solo queda el BLOQUEADO del minuto 14.
        reloj.avanzar(Duration.ofMinutes(6));
        login(usuario.matricula(), DatosPrueba.CLAVE).andExpect(status().isOk());
    }

    @Test
    void unLoginCorrectoReiniciaLaCuentaDeFallos() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        for (int i = 0; i < 4; i++) {
            rechazado(login(usuario.matricula(), "Mala." + i));
        }
        reloj.avanzar(Duration.ofSeconds(1));
        login(usuario.matricula(), DatosPrueba.CLAVE).andExpect(status().isOk());
        reloj.avanzar(Duration.ofSeconds(1));
        for (int i = 0; i < 4; i++) {
            rechazado(login(usuario.matricula(), "Mala." + i));
        }
        login(usuario.matricula(), DatosPrueba.CLAVE).andExpect(status().isOk());
    }

    @Test
    void intentosSimultaneosNoRebasanElLimite() throws Exception {
        UsuarioPrueba usuario = datos.crearPersonal();
        for (int i = 0; i < 4; i++) {
            rechazado(login(usuario.matricula(), "Mala." + i));
        }
        int hilos = 4;
        CountDownLatch salida = new CountDownLatch(1);
        ExecutorService ejecutor = Executors.newFixedThreadPool(hilos);
        List<Future<Boolean>> resultados = new ArrayList<>();
        for (int i = 0; i < hilos; i++) {
            resultados.add(ejecutor.submit(() -> {
                salida.await();
                try {
                    autenticacion.login(new SolicitudLogin(usuario.matricula(), "Mala.Concurrente"), CONTEXTO);
                    return true;
                } catch (CredencialesInvalidasException esperado) {
                    return false;
                }
            }));
        }
        salida.countDown();
        for (Future<Boolean> resultado : resultados) {
            assertThat(resultado.get()).isFalse();
        }
        ejecutor.shutdown();
        List<Object> detalles = datos.eventos(usuario.id()).stream().map(e -> e.get("des_detalle")).toList();
        // 4 previos + 1 comparacion real; los otros 3 intentos simultaneos ya ven el bloqueo.
        assertThat(detalles.stream().filter("CONTRASENA_INCORRECTA"::equals).count()).isEqualTo(5);
        assertThat(detalles.stream().filter("BLOQUEADO"::equals).count()).isEqualTo(3);
    }

    @Test
    void entradaVaciaODemasiadoLargaEs400ConSobre() throws Exception {
        login(" ", "x").andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value(400))
                .andExpect(jsonPath("$.success").value(false));
        login("u".repeat(101), "x").andExpect(status().isBadRequest());
        login("usuario", "").andExpect(status().isBadRequest());
        login("usuario", "c".repeat(129)).andExpect(status().isBadRequest());
        rechazado(login("usuario.que.no.existe", "c".repeat(128)));
    }

    private String rechazado(ResultActions resultado) throws Exception {
        return resultado.andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.businessMessage").value(MensajesAutenticacion.CREDENCIALES_INCORRECTAS))
                .andExpect(jsonPath("$.code").value(401))
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.data").doesNotExist())
                .andReturn().getResponse().getContentAsString();
    }
}
