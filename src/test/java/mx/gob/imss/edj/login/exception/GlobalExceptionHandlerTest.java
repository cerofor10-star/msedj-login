package mx.gob.imss.edj.login.exception;

import mx.gob.imss.edj.login.helpers.HelpersResponseService;
import mx.gob.imss.edj.login.helpers.MensajesRespuesta;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import static org.junit.jupiter.api.Assertions.*;

class GlobalExceptionHandlerTest {
    @Test
    void transformaErrorNegocioSinFiltrarDatosSensibles() {
        var handler = new GlobalExceptionHandler(new HelpersResponseService());
        var respuesta = handler.negocio(new ReglaNegocioException("secreto-sintetico"));
        assertEquals(HttpStatus.UNPROCESSABLE_CONTENT, respuesta.getStatusCode());
        assertNotNull(respuesta.getBody());
        assertEquals(422, respuesta.getBody().getCode());
        assertFalse(respuesta.getBody().isSuccess());
        assertNull(respuesta.getBody().getData());
        assertEquals(MensajesRespuesta.OPERACION_NO_COMPLETADA, respuesta.getBody().getBusinessMessage());
        assertFalse(respuesta.getBody().getBusinessMessage().contains("secreto-sintetico"));
    }

    @Test
    void resumenSeguroNoIncluyeMensajesDeExcepcionNiDeCausas() {
        var causa = new IllegalArgumentException("CURP-SINTETICA-CAUSA");
        var error = new IllegalStateException("CURP-SINTETICA", causa);
        String resumen = GlobalExceptionHandler.resumenSeguro(error);
        assertTrue(resumen.startsWith(IllegalStateException.class.getName()));
        assertTrue(resumen.contains(IllegalArgumentException.class.getName()));
        assertFalse(resumen.contains("CURP-SINTETICA"));
    }
}
