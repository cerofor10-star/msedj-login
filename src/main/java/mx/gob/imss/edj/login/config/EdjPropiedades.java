package mx.gob.imss.edj.login.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.List;

/**
 * Configuracion del servicio (prefijo {@code edj}). Se valida al arrancar: si algun valor es incorrecto la
 * aplicacion no inicia y el mensaje indica la propiedad y el motivo (nunca el valor del secreto).
 */
@ConfigurationProperties(prefix = "edj")
public record EdjPropiedades(Jwt jwt, Refresh refresh, Sesion sesion, Autenticacion autenticacion,
                             Http http, Cors cors) {

    public EdjPropiedades {
        ValidadorConfiguracion.validar(jwt, refresh, sesion, autenticacion, http);
        cors = cors == null ? new Cors(List.of()) : cors;
    }

    /** Token de acceso JWT HS256. El secreto llega por la variable de entorno EDJ_JWT_SECRETO (Base64). */
    public record Jwt(String secreto, String emisor, int expiracionMinutos) {
        public Duration vigencia() {
            return Duration.ofMinutes(expiracionMinutos);
        }

        public byte[] claveHmac() {
            return ValidadorConfiguracion.decodificarSecreto(secreto);
        }

        @Override
        public String toString() {
            // Nunca exponer el secreto (p. ej. en el informe de condiciones o en un log de depuracion).
            return "Jwt[emisor=" + emisor + ", expiracionMinutos=" + expiracionMinutos + "]";
        }
    }

    /** Refresh token JWT HS256 (misma clave y emisor que el token de acceso). */
    public record Refresh(int expiracionMinutos) {
        public Duration vigencia() {
            return Duration.ofMinutes(expiracionMinutos);
        }
    }

    /** Duracion maxima de una sesion desde el login original; las rotaciones no la extienden. */
    public record Sesion(int duracionMaximaHoras) {
        public Duration duracionMaxima() {
            return Duration.ofHours(duracionMaximaHoras);
        }
    }

    /** Validacion de credenciales y bloqueo por intentos fallidos. */
    public record Autenticacion(String tipo, String dominioPorOmision, int pbkdf2Iteraciones, int intentosMaximos,
                                int ventanaBloqueoMinutos) {
        public Duration ventanaBloqueo() {
            return Duration.ofMinutes(ventanaBloqueoMinutos);
        }
    }

    /** Limites de la entrada HTTP. */
    public record Http(int maxCuerpoBytes) {
    }

    /** Origenes del frontend autorizados por CORS (lista vacia = ninguno). */
    public record Cors(List<String> origenesPermitidos) {
        public Cors {
            origenesPermitidos = origenesPermitidos == null ? List.of() : List.copyOf(origenesPermitidos);
        }
    }
}
