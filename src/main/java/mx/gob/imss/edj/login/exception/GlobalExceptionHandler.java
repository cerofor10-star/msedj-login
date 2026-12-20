package mx.gob.imss.edj.login.exception;

import mx.gob.imss.edj.login.dto.response.ResponseServiceDto;
import mx.gob.imss.edj.login.helpers.HelpersResponseService;
import mx.gob.imss.edj.login.helpers.MensajesAutenticacion;
import mx.gob.imss.edj.login.helpers.MensajesRespuesta;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

/**
 * Manejo global seguro de errores.
 * - Las excepciones estandar de Spring MVC (400, 404, 405, 406, 413, 415, ...) las clasifica
 *   ResponseEntityExceptionHandler con su codigo real; aqui solo se sustituye el cuerpo por ResponseServiceDto.
 * - Las excepciones con @ResponseStatus conservan su codigo.
 * - Solo lo inesperado se convierte en 500, con mensaje generico.
 * Nunca se publican ex.getMessage(), stack traces ni datos de la solicitud.
 */
@RestControllerAdvice
public class GlobalExceptionHandler extends ResponseEntityExceptionHandler {
    private static final Logger LOG = LoggerFactory.getLogger(GlobalExceptionHandler.class);
    private static final int MAX_CAUSAS_REGISTRADAS = 5;

    private final HelpersResponseService helpers;

    public GlobalExceptionHandler(HelpersResponseService helpers) {
        this.helpers = helpers;
    }

    @ExceptionHandler(ReglaNegocioException.class)
    public ResponseEntity<ResponseServiceDto> negocio(ReglaNegocioException ex) {
        // Mensaje fijo: JAMÁS ex.getMessage(), podría contener datos personales.
        var estado = HttpStatus.UNPROCESSABLE_CONTENT;
        return ResponseEntity.status(estado)
                .body(helpers.buildError(MensajesRespuesta.OPERACION_NO_COMPLETADA, estado));
    }

    /** Todo fallo de login: 401 con el mismo mensaje generico, sin importar la causa. */
    @ExceptionHandler(CredencialesInvalidasException.class)
    public ResponseEntity<ResponseServiceDto> credencialesInvalidas(CredencialesInvalidasException ex) {
        return noAutenticado(MensajesAutenticacion.CREDENCIALES_INCORRECTAS);
    }

    /** Todo fallo de refresh, me y logout: 401 "Sesion no valida". */
    @ExceptionHandler(SesionNoValidaException.class)
    public ResponseEntity<ResponseServiceDto> sesionNoValida(SesionNoValidaException ex) {
        return noAutenticado(MensajesAutenticacion.SESION_NO_VALIDA);
    }

    /** Spring Security dentro de MVC: 401 con sobre (nunca el 500 generico). */
    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<ResponseServiceDto> autenticacion(AuthenticationException ex) {
        return noAutenticado(MensajesRespuesta.NO_AUTENTICADO);
    }

    /** Spring Security dentro de MVC: 403 con sobre (nunca el 500 generico). */
    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<ResponseServiceDto> accesoDenegado(AccessDeniedException ex) {
        var estado = HttpStatus.FORBIDDEN;
        return ResponseEntity.status(estado).body(helpers.buildError(MensajesRespuesta.NO_AUTORIZADO, estado));
    }

    private ResponseEntity<ResponseServiceDto> noAutenticado(String mensajeAprobado) {
        var estado = HttpStatus.UNAUTHORIZED;
        return ResponseEntity.status(estado).body(helpers.buildError(mensajeAprobado, estado));
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Object> inesperado(Exception ex, WebRequest request) {
        ResponseStatus anotado = AnnotatedElementUtils.findMergedAnnotation(ex.getClass(), ResponseStatus.class);
        if (anotado != null) {
            // Error HTTP legitimo declarado por la excepcion: se respeta su codigo, no se convierte en 500.
            return handleExceptionInternal(ex, null, new HttpHeaders(), anotado.code(), request);
        }
        return handleExceptionInternal(ex, null, new HttpHeaders(), HttpStatus.INTERNAL_SERVER_ERROR, request);
    }

    @Override
    protected ResponseEntity<Object> handleExceptionInternal(Exception ex, Object body, HttpHeaders headers,
                                                             HttpStatusCode statusCode, WebRequest request) {
        ResponseEntity<Object> base = super.handleExceptionInternal(ex, null, headers, statusCode, request);
        if (base == null) {
            return null; // respuesta ya comprometida: no se puede escribir cuerpo
        }
        if (statusCode.is5xxServerError()) {
            LOG.error("Error interno no controlado: {}", resumenSeguro(ex));
        }
        if (statusCode.value() == HttpStatus.NOT_ACCEPTABLE.value()) {
            // El cliente no acepta JSON: 406 sin cuerpo, evita un segundo error de negociacion.
            return ResponseEntity.status(statusCode).headers(base.getHeaders()).build();
        }
        return ResponseEntity.status(statusCode).headers(base.getHeaders())
                .body(helpers.buildError(MensajesRespuesta.paraEstado(statusCode.value()), statusCode));
    }

    /** Clase y ubicacion de la excepcion y sus causas, sin mensajes (pueden contener datos personales). */
    static String resumenSeguro(Throwable ex) {
        var resumen = new StringBuilder();
        Throwable actual = ex;
        for (int nivel = 0; actual != null && nivel < MAX_CAUSAS_REGISTRADAS; nivel++) {
            if (nivel > 0) {
                resumen.append(" <- causa: ");
            }
            resumen.append(actual.getClass().getName());
            StackTraceElement[] traza = actual.getStackTrace();
            if (traza.length > 0) {
                resumen.append(" en ").append(traza[0].getClassName()).append('.')
                        .append(traza[0].getMethodName()).append(':').append(traza[0].getLineNumber());
            }
            actual = actual.getCause(); // getCause() nunca devuelve la propia excepcion; los ciclos los corta el limite
        }
        return resumen.toString();
    }
}
