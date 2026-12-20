package mx.gob.imss.edj.login.exception;

import mx.gob.imss.edj.login.dto.response.ResponseServiceDto;
import mx.gob.imss.edj.login.helpers.HelpersResponseService;
import mx.gob.imss.edj.login.helpers.MensajesAutenticacion;
import mx.gob.imss.edj.login.helpers.MensajesRespuesta;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.InsufficientAuthenticationException;

import static org.assertj.core.api.Assertions.assertThat;

/** Mensajes genericos: la causa real nunca llega al cliente y code coincide con el estado HTTP. */
class GlobalExceptionHandlerAutenticacionTest {

    private final GlobalExceptionHandler manejador = new GlobalExceptionHandler(new HelpersResponseService());

    private static void esperar(ResponseEntity<ResponseServiceDto> respuesta, int estado, String mensaje) {
        assertThat(respuesta.getStatusCode().value()).isEqualTo(estado);
        assertThat(respuesta.getBody()).isNotNull();
        assertThat(respuesta.getBody().getCode()).isEqualTo(estado);
        assertThat(respuesta.getBody().isSuccess()).isFalse();
        assertThat(respuesta.getBody().getData()).isNull();
        assertThat(respuesta.getBody().getBusinessMessage()).isEqualTo(mensaje);
    }

    @Test
    void falloDeLoginYDeSesionUsanSuMensajeGenerico() {
        esperar(manejador.credencialesInvalidas(new CredencialesInvalidasException()), 401,
                MensajesAutenticacion.CREDENCIALES_INCORRECTAS);
        esperar(manejador.sesionNoValida(new SesionNoValidaException()), 401, MensajesAutenticacion.SESION_NO_VALIDA);
        assertThat(new CredencialesInvalidasException().getStackTrace()).isEmpty();
    }

    @Test
    void excepcionesDeSpringSecurityDentroDeMvcSon401y403() {
        esperar(manejador.autenticacion(new InsufficientAuthenticationException("dato-sintetico")), 401,
                MensajesRespuesta.NO_AUTENTICADO);
        esperar(manejador.accesoDenegado(new AccessDeniedException("dato-sintetico")), 403, MensajesRespuesta.NO_AUTORIZADO);
    }
}
