package mx.gob.imss.edj.login.exception;

import mx.gob.imss.edj.login.helpers.HelpersResponseService;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.context.request.ServletWebRequest;

import static org.assertj.core.api.Assertions.assertThat;

/** Registro seguro del 500 con las excepciones propias (sin traza) y respuestas ya comprometidas. */
class GlobalExceptionHandlerRegistroTest {

    @Test
    void excepcionSinTrazaYCadenaLargaSeResumenSinMensajes() {
        assertThat(GlobalExceptionHandler.resumenSeguro(new SesionNoValidaException()))
                .isEqualTo(SesionNoValidaException.class.getName());
        Throwable cadena = new IllegalStateException("dato-0");
        for (int i = 1; i <= 7; i++) {
            cadena = new IllegalStateException("dato-" + i, cadena);
        }
        String resumen = GlobalExceptionHandler.resumenSeguro(cadena);
        assertThat(resumen.split(" <- causa: ")).hasSize(5);
        assertThat(resumen).doesNotContain("dato-");
    }

    @Test
    void respuestaYaComprometidaNoEscribeCuerpo() {
        MockHttpServletResponse respuesta = new MockHttpServletResponse();
        respuesta.setCommitted(true);
        var manejador = new GlobalExceptionHandler(new HelpersResponseService());
        assertThat(manejador.inesperado(new IllegalStateException("x"),
                new ServletWebRequest(new MockHttpServletRequest(), respuesta))).isNull();
    }
}
