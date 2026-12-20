package mx.gob.imss.edj.login.helpers;

/**
 * Mensajes tecnicos publicos y seguros: no contienen datos de la solicitud ni texto de excepciones.
 * Sustituir por el catalogo de mensajes aprobado (MSG) cuando exista; no concatenar datos de entrada.
 */
public final class MensajesRespuesta {
    public static final String SOLICITUD_INVALIDA = "La solicitud no es válida.";
    public static final String NO_AUTENTICADO = "Se requiere autenticación.";
    public static final String NO_AUTORIZADO = "No cuenta con permisos para realizar la operación.";
    public static final String RECURSO_NO_ENCONTRADO = "El recurso solicitado no existe.";
    public static final String METODO_NO_PERMITIDO = "El método HTTP no está permitido para este recurso.";
    public static final String CONFLICTO = "La operación entra en conflicto con el estado actual del recurso.";
    public static final String CONTENIDO_DEMASIADO_GRANDE = "El contenido de la solicitud excede el tamaño permitido.";
    public static final String TIPO_CONTENIDO_NO_SOPORTADO = "El tipo de contenido de la solicitud no está soportado.";
    public static final String OPERACION_NO_COMPLETADA = "No fue posible completar la operación solicitada.";
    public static final String SOLICITUD_NO_PROCESADA = "La solicitud no pudo ser procesada.";
    public static final String ERROR_INTERNO = "Ocurrió un error interno. Intente más tarde.";

    private MensajesRespuesta() {
    }

    /** Mensaje seguro por codigo HTTP de error; cualquier 5xx recibe el mensaje generico interno. */
    public static String paraEstado(int codigoHttp) {
        if (codigoHttp >= 500) {
            return ERROR_INTERNO;
        }
        return switch (codigoHttp) {
            case 400 -> SOLICITUD_INVALIDA;
            case 401 -> NO_AUTENTICADO;
            case 403 -> NO_AUTORIZADO;
            case 404 -> RECURSO_NO_ENCONTRADO;
            case 405 -> METODO_NO_PERMITIDO;
            case 409 -> CONFLICTO;
            case 413 -> CONTENIDO_DEMASIADO_GRANDE;
            case 415 -> TIPO_CONTENIDO_NO_SOPORTADO;
            case 422 -> OPERACION_NO_COMPLETADA;
            default -> SOLICITUD_NO_PROCESADA;
        };
    }
}
