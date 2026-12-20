package mx.gob.imss.edj.login.config;

import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ValidadorConfiguracionTest {

    private static final String SECRETO = Base64.getEncoder().encodeToString(new byte[32]);

    static EdjPropiedades.Jwt jwt(String secreto, int minutos) {
        return new EdjPropiedades.Jwt(secreto, "msedj-login", minutos);
    }

    static EdjPropiedades.Autenticacion autenticacion(int iteraciones, int intentos, int ventana) {
        return new EdjPropiedades.Autenticacion("base-datos", "metro", iteraciones, intentos, ventana);
    }

    private static EdjPropiedades crear(EdjPropiedades.Jwt jwt, EdjPropiedades.Refresh refresh, EdjPropiedades.Sesion sesion,
                                        EdjPropiedades.Autenticacion autenticacion, EdjPropiedades.Http http) {
        return new EdjPropiedades(jwt, refresh, sesion, autenticacion, http, null);
    }

    private static void falla(String esperado, EdjPropiedades.Jwt jwt, EdjPropiedades.Refresh refresh,
                              EdjPropiedades.Sesion sesion, EdjPropiedades.Autenticacion autenticacion,
                              EdjPropiedades.Http http) {
        assertThatThrownBy(() -> crear(jwt, refresh, sesion, autenticacion, http))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining(esperado);
    }

    private static final EdjPropiedades.Refresh REFRESH = new EdjPropiedades.Refresh(32);
    private static final EdjPropiedades.Sesion SESION = new EdjPropiedades.Sesion(12);
    private static final EdjPropiedades.Http HTTP = new EdjPropiedades.Http(16384);

    @Test
    void configuracionValidaYValoresDerivados() {
        EdjPropiedades p = crear(jwt(SECRETO, 30), REFRESH, SESION, autenticacion(600_000, 5, 15), HTTP);
        assertThat(p.jwt().vigencia().toMinutes()).isEqualTo(30);
        assertThat(p.refresh().vigencia().toMinutes()).isEqualTo(32);
        assertThat(p.sesion().duracionMaxima().toHours()).isEqualTo(12);
        assertThat(p.autenticacion().ventanaBloqueo().toMinutes()).isEqualTo(15);
        assertThat(p.jwt().claveHmac()).hasSize(32);
        assertThat(p.cors().origenesPermitidos()).isEmpty();
        assertThat(p.jwt().toString()).doesNotContain(SECRETO).contains("msedj-login");
        EdjPropiedades conCors = new EdjPropiedades(jwt(SECRETO, 30), REFRESH, SESION, autenticacion(600_000, 5, 15), HTTP,
                new EdjPropiedades.Cors(List.of("http://a")));
        assertThat(conCors.cors().origenesPermitidos()).containsExactly("http://a");
        assertThat(new EdjPropiedades.Cors(null).origenesPermitidos()).isEmpty();
        // Base64 URL tambien se acepta.
        byte[] bytes = new byte[40];
        bytes[0] = (byte) 0xFB;
        bytes[1] = (byte) 0xFF;
        String url = Base64.getUrlEncoder().encodeToString(bytes);
        assertThat(crear(jwt(url, 30), REFRESH, SESION, autenticacion(600_000, 5, 15), HTTP).jwt().claveHmac()).hasSize(40);
    }

    @Test
    void secretoAusenteCortoOMalFormadoNoArranca() {
        var a = autenticacion(600_000, 5, 15);
        falla("edj.jwt.secreto es obligatorio", jwt(null, 30), REFRESH, SESION, a, HTTP);
        falla("edj.jwt.secreto es obligatorio", jwt(" ", 30), REFRESH, SESION, a, HTTP);
        String corto = Base64.getEncoder().encodeToString(new byte[31]);
        assertThatThrownBy(() -> crear(jwt(corto, 30), REFRESH, SESION, a, HTTP))
                .hasMessageContaining("al menos 256 bits").hasMessageContaining("tiene 248 bits").hasMessageNotContaining(corto);
        falla("edj.jwt.secreto no es Base64 valido", jwt("no es base64 !!", 30), REFRESH, SESION, a, HTTP);
        falla("edj.jwt.emisor es obligatorio", new EdjPropiedades.Jwt(SECRETO, " ", 30), REFRESH, SESION, a, HTTP);
        falla("edj.jwt.emisor es obligatorio", new EdjPropiedades.Jwt(SECRETO, null, 30), REFRESH, SESION, a, HTTP);
        falla("edj.jwt.expiracion-minutos debe ser positivo", jwt(SECRETO, 0), REFRESH, SESION, a, HTTP);
    }

    @Test
    void vigenciasIncoherentesNoArrancan() {
        var a = autenticacion(600_000, 5, 15);
        falla("edj.refresh.expiracion-minutos (30) debe ser mayor que edj.jwt.expiracion-minutos (30)",
                jwt(SECRETO, 30), new EdjPropiedades.Refresh(30), SESION, a, HTTP);
        falla("edj.refresh.expiracion-minutos (20) debe ser mayor", jwt(SECRETO, 30), new EdjPropiedades.Refresh(20), SESION, a, HTTP);
        falla("edj.sesion.duracion-maxima-horas (1 h) debe ser mayor o igual que edj.refresh.expiracion-minutos (90 min)",
                jwt(SECRETO, 30), new EdjPropiedades.Refresh(90), new EdjPropiedades.Sesion(1), a, HTTP);
        falla("edj.sesion.duracion-maxima-horas debe ser positivo", jwt(SECRETO, 30), REFRESH, new EdjPropiedades.Sesion(0), a, HTTP);
        falla("edj.refresh es obligatorio", jwt(SECRETO, 30), null, SESION, a, HTTP);
        falla("edj.sesion es obligatorio", jwt(SECRETO, 30), REFRESH, null, a, HTTP);
        falla("edj.jwt es obligatorio", null, REFRESH, null, a, HTTP);
        falla("edj.jwt es obligatorio", null, null, SESION, a, HTTP);
        // Duracion maxima igual al refresh: valida.
        assertThat(crear(jwt(SECRETO, 30), new EdjPropiedades.Refresh(60), new EdjPropiedades.Sesion(1), a, HTTP)).isNotNull();
    }

    @Test
    void autenticacionYHttpInvalidosNoArrancan() {
        falla("edj.autenticacion.pbkdf2-iteraciones debe estar entre 120000 y 10000000 (valor: 119999)",
                jwt(SECRETO, 30), REFRESH, SESION, autenticacion(119_999, 5, 15), HTTP);
        falla("edj.autenticacion.pbkdf2-iteraciones", jwt(SECRETO, 30), REFRESH, SESION, autenticacion(10_000_001, 5, 15), HTTP);
        falla("edj.autenticacion.intentos-maximos debe ser positivo", jwt(SECRETO, 30), REFRESH, SESION, autenticacion(600_000, 0, 15), HTTP);
        falla("edj.autenticacion.ventana-bloqueo-minutos debe ser positivo", jwt(SECRETO, 30), REFRESH, SESION, autenticacion(600_000, 5, 0), HTTP);
        falla("edj.autenticacion es obligatorio", jwt(SECRETO, 30), REFRESH, SESION, null, HTTP);
        falla("edj.autenticacion.tipo es obligatorio", jwt(SECRETO, 30), REFRESH, SESION,
                new EdjPropiedades.Autenticacion(null, "metro", 600_000, 5, 15), HTTP);
        falla("edj.autenticacion.tipo es obligatorio", jwt(SECRETO, 30), REFRESH, SESION,
                new EdjPropiedades.Autenticacion(" ", "metro", 600_000, 5, 15), HTTP);
        falla("edj.autenticacion.dominio-por-omision es obligatorio", jwt(SECRETO, 30), REFRESH, SESION,
                new EdjPropiedades.Autenticacion("base-datos", null, 600_000, 5, 15), HTTP);
        falla("edj.autenticacion.dominio-por-omision es obligatorio", jwt(SECRETO, 30), REFRESH, SESION,
                new EdjPropiedades.Autenticacion("base-datos", "", 600_000, 5, 15), HTTP);
        falla("edj.http.max-cuerpo-bytes debe ser positivo", jwt(SECRETO, 30), REFRESH, SESION, autenticacion(600_000, 5, 15),
                new EdjPropiedades.Http(0));
        falla("edj.http es obligatorio", jwt(SECRETO, 30), REFRESH, SESION, autenticacion(600_000, 5, 15), null);
    }
}
