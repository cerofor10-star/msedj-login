package mx.gob.imss.edj.login.helpers;

import mx.gob.imss.edj.login.dto.response.ResponseServiceDto;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.stereotype.Component;

import java.util.regex.Pattern;

/**
 * Adaptacion segura del helper institucional (firmas publicas sin cambios).
 * ORIGEN DEL MENSAJE: debe ser un mensaje AUTORIZADO, es decir, una constante del codigo, el catalogo
 * tecnico {@link MensajesRespuesta} o el catalogo funcional aprobado del sistema (MSG de requisitos,
 * enum o MessageSource por clave). Nunca ex.getMessage(), toString() de excepciones ni datos de la solicitud.
 * La validacion de este helper es una ultima barrera: rechaza mensajes nulos, vacios, demasiado largos,
 * con caracteres de control o con rasgos de texto tecnico de excepciones; no sustituye el control de origen.
 * No impone un catalogo universal: cualquier mensaje funcional legitimo es aceptado.
 */
@Component
public class HelpersResponseService {
    public static final int LONGITUD_MAXIMA_MENSAJE = 300;
    private static final Pattern TEXTO_TECNICO = Pattern.compile("(?:[a-z_$][\\w$]*\\.)+[A-Z][\\w$]*(?:Exception|Error)\\b|\\b[A-Z][\\w$]*Exception\\b|Caused by:|\\bat\\s+[\\w$.]+\\([\\w$]*\\.java:\\d+\\)|\\bSQLSTATE\\b|\\bORA-\\d{5}\\b");

    public ResponseServiceDto buildExito(String mensajeAprobado, Object datos) {
        return new ResponseServiceDto(validarMensaje(mensajeAprobado), datos, true, HttpStatus.OK.value());
    }

    public ResponseServiceDto buildError(String mensajeAprobado) {
        return buildError(mensajeAprobado, HttpStatus.INTERNAL_SERVER_ERROR);
    }

    public ResponseServiceDto buildError(String mensajeAprobado, HttpStatusCode estado) {
        if (estado == null || !estado.isError()) {
            throw new IllegalArgumentException("Se requiere estado HTTP de error");
        }
        return new ResponseServiceDto(validarMensaje(mensajeAprobado), null, false, estado.value());
    }

    private static String validarMensaje(String mensajeAprobado) {
        if (mensajeAprobado == null || mensajeAprobado.isBlank()) {
            throw new IllegalArgumentException("Se requiere un mensaje aprobado");
        }
        if (mensajeAprobado.length() > LONGITUD_MAXIMA_MENSAJE) {
            throw new IllegalArgumentException("El mensaje excede la longitud permitida");
        }
        if (mensajeAprobado.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("El mensaje contiene caracteres de control");
        }
        if (TEXTO_TECNICO.matcher(mensajeAprobado).find()) {
            // No se incluye el texto rechazado en la excepcion: podria contener datos personales.
            throw new IllegalArgumentException("El mensaje parece texto tecnico de una excepcion");
        }
        return mensajeAprobado;
    }
}
