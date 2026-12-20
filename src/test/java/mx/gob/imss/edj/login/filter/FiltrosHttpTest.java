package mx.gob.imss.edj.login.filter;

import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import mx.gob.imss.edj.login.config.EdjPropiedades;
import mx.gob.imss.edj.login.helpers.EscritorRespuestaError;
import mx.gob.imss.edj.login.helpers.HelpersResponseService;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import tools.jackson.databind.json.JsonMapper;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FiltrosHttpTest {

    private static final int LIMITE = 10;
    private final LimiteCuerpoFilter limite = new LimiteCuerpoFilter(new EdjPropiedades(
            new EdjPropiedades.Jwt(Base64.getEncoder().encodeToString(new byte[32]), "msedj-login", 30),
            new EdjPropiedades.Refresh(32), new EdjPropiedades.Sesion(12),
            new EdjPropiedades.Autenticacion("base-datos", "metro", 120_000, 5, 15), new EdjPropiedades.Http(LIMITE), null),
            new EscritorRespuestaError(new HelpersResponseService(), JsonMapper.builder().build()));

    private static MockHttpServletRequest peticion(byte[] cuerpo, boolean fragmentada) {
        MockHttpServletRequest peticion = new MockHttpServletRequest("POST", "/api/v1/auth/login") {
            @Override
            public long getContentLengthLong() {
                return fragmentada ? -1 : super.getContentLengthLong();
            }
        };
        peticion.setContent(cuerpo);
        if (fragmentada) {
            peticion.addHeader(HttpHeaders.TRANSFER_ENCODING, "chunked");
        }
        return peticion;
    }

    @Test
    void contentLengthEnElLimitePasaYLimiteMasUnoEs413ConSobre() throws Exception {
        MockFilterChain cadena = new MockFilterChain();
        limite.doFilter(peticion(new byte[LIMITE], false), new MockHttpServletResponse(), cadena);
        assertThat(cadena.getRequest()).isNotNull();

        MockHttpServletResponse respuesta = new MockHttpServletResponse();
        MockFilterChain noUsada = new MockFilterChain();
        limite.doFilter(peticion(new byte[LIMITE + 1], false), respuesta, noUsada);
        assertThat(noUsada.getRequest()).isNull();
        assertThat(respuesta.getStatus()).isEqualTo(413);
        assertThat(respuesta.getHeader(HttpHeaders.CONNECTION)).isEqualTo("close");
        assertThat(respuesta.getContentAsString(StandardCharsets.UTF_8)).contains("\"code\":413", "\"success\":false");
    }

    @Test
    void cuerpoFragmentadoSeLeeHastaElLimite() throws Exception {
        MockHttpServletResponse respuesta = new MockHttpServletResponse();
        limite.doFilter(peticion(new byte[LIMITE + 5], true), respuesta, new MockFilterChain());
        assertThat(respuesta.getStatus()).isEqualTo(413);

        MockFilterChain cadena = new MockFilterChain();
        limite.doFilter(peticion("0123456789".getBytes(StandardCharsets.UTF_8), true), new MockHttpServletResponse(), cadena);
        HttpServletRequest entregada = (HttpServletRequest) cadena.getRequest();
        assertThat(entregada.getContentLength()).isEqualTo(LIMITE);
        assertThat(entregada.getContentLengthLong()).isEqualTo(LIMITE);
        ServletInputStream flujo = entregada.getInputStream();
        assertThat(flujo.isReady()).isTrue();
        assertThat(flujo.read()).isEqualTo('0');
        assertThat(flujo.isFinished()).isFalse();
        byte[] resto = new byte[20];
        assertThat(flujo.read(resto, 0, 20)).isEqualTo(9);
        assertThat(flujo.read(resto, 0, 20)).isEqualTo(-1);
        assertThat(flujo.isFinished()).isTrue();
        assertThat(flujo.read()).isEqualTo(-1);
        assertThat(entregada.getReader().readLine()).isEqualTo("0123456789");
        assertThatThrownBy(() -> flujo.setReadListener(null)).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void sinLongitudNiFragmentacionPasaSinLeer() throws Exception {
        MockHttpServletRequest peticion = new MockHttpServletRequest("GET", "/actuator/health") {
            @Override
            public long getContentLengthLong() {
                return -1;
            }
        };
        MockFilterChain cadena = new MockFilterChain();
        limite.doFilter(peticion, new MockHttpServletResponse(), cadena);
        assertThat(cadena.getRequest()).isSameAs(peticion);
    }

    @Test
    void acceptSegunRfc9110ElRangoMasEspecificoDecide() {
        assertThat(NegociacionAcceptFilter.jsonRechazado(null)).isFalse();
        assertThat(NegociacionAcceptFilter.jsonRechazado(" ")).isFalse();
        assertThat(NegociacionAcceptFilter.jsonRechazado("application/json;q=0")).isTrue();
        assertThat(NegociacionAcceptFilter.jsonRechazado("application/json;q=0, */*;q=0.1")).isTrue();
        assertThat(NegociacionAcceptFilter.jsonRechazado("*/*;q=0.1, application/json;q=0")).isTrue();
        assertThat(NegociacionAcceptFilter.jsonRechazado("application/*;q=0, */*")).isTrue();
        assertThat(NegociacionAcceptFilter.jsonRechazado("application/json, */*;q=0")).isFalse();
        assertThat(NegociacionAcceptFilter.jsonRechazado("application/*;q=0.5, */*;q=0")).isFalse();
        assertThat(NegociacionAcceptFilter.jsonRechazado("*/*;q=0")).isTrue();
        assertThat(NegociacionAcceptFilter.jsonRechazado("application/json;q=0.2, application/*;q=0")).isFalse();
        assertThat(NegociacionAcceptFilter.jsonRechazado("*/*;q=0, application/*")).isFalse();
        assertThat(NegociacionAcceptFilter.jsonRechazado("text/html")).isFalse();
        assertThat(NegociacionAcceptFilter.jsonRechazado("no es un tipo;;")).isFalse();
    }

    @Test
    void filtroAcceptSoloActuaEnLaApi() throws Exception {
        NegociacionAcceptFilter filtro = new NegociacionAcceptFilter();
        MockHttpServletRequest api = new MockHttpServletRequest("POST", "/api/v1/auth/validar");
        api.addHeader(HttpHeaders.ACCEPT, "application/json;q=0");
        MockHttpServletResponse respuesta = new MockHttpServletResponse();
        MockFilterChain cadena = new MockFilterChain();
        filtro.doFilter(api, respuesta, cadena);
        assertThat(respuesta.getStatus()).isEqualTo(406);
        assertThat(respuesta.getContentLength()).isZero();
        assertThat(cadena.getRequest()).isNull();

        MockHttpServletRequest salud = new MockHttpServletRequest("GET", "/actuator/health");
        salud.addHeader(HttpHeaders.ACCEPT, "application/json;q=0");
        MockFilterChain otra = new MockFilterChain();
        filtro.doFilter(salud, new MockHttpServletResponse(), otra);
        assertThat(otra.getRequest()).isSameAs(salud);
    }
}
