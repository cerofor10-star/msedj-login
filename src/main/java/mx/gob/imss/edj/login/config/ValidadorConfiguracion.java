package mx.gob.imss.edj.login.config;

import mx.gob.imss.edj.login.util.Crypto;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * Reglas de arranque de la configuracion {@code edj.*}. Reune todos los errores en un solo mensaje que nombra
 * la propiedad y el motivo. El valor del secreto JWT nunca aparece en el mensaje.
 */
public final class ValidadorConfiguracion {

    /** HS256 exige una clave de al menos 256 bits (RFC 7518, seccion 3.2). */
    public static final int BITS_MINIMOS_SECRETO = 256;
    /** Minimo de iteraciones PBKDF2 para hashes nuevos (las de mspua-usuarios). */
    static final int ITERACIONES_PBKDF2_MINIMAS = Crypto.ITERACIONES_COMPATIBLES;

    private ValidadorConfiguracion() {
    }

    static void validar(EdjPropiedades.Jwt jwt, EdjPropiedades.Refresh refresh, EdjPropiedades.Sesion sesion,
                        EdjPropiedades.Autenticacion autenticacion, EdjPropiedades.Http http) {
        List<String> errores = new ArrayList<>();
        validarJwt(jwt, errores);
        validarVigencias(jwt, refresh, sesion, errores);
        validarAutenticacion(autenticacion, errores);
        if (http == null) {
            errores.add("edj.http es obligatorio");
        } else if (http.maxCuerpoBytes() <= 0) {
            errores.add("edj.http.max-cuerpo-bytes debe ser positivo (valor: " + http.maxCuerpoBytes() + ")");
        }
        if (!errores.isEmpty()) {
            throw new IllegalStateException("Configuracion invalida de msedj-login: " + String.join("; ", errores));
        }
    }

    private static void validarJwt(EdjPropiedades.Jwt jwt, List<String> errores) {
        if (jwt == null) {
            errores.add("edj.jwt es obligatorio");
            return;
        }
        if (jwt.secreto() == null || jwt.secreto().isBlank()) {
            errores.add("edj.jwt.secreto es obligatorio (variable de entorno EDJ_JWT_SECRETO, en Base64)");
        } else {
            try {
                int bits = decodificarSecreto(jwt.secreto()).length * Byte.SIZE;
                if (bits < BITS_MINIMOS_SECRETO) {
                    errores.add("edj.jwt.secreto debe tener al menos " + BITS_MINIMOS_SECRETO
                            + " bits una vez decodificado de Base64 (tiene " + bits + " bits)");
                }
            } catch (IllegalArgumentException ex) {
                errores.add("edj.jwt.secreto no es Base64 valido");
            }
        }
        if (jwt.emisor() == null || jwt.emisor().isBlank()) {
            errores.add("edj.jwt.emisor es obligatorio");
        }
        if (jwt.expiracionMinutos() <= 0) {
            errores.add("edj.jwt.expiracion-minutos debe ser positivo (valor: " + jwt.expiracionMinutos() + ")");
        }
    }

    private static void validarVigencias(EdjPropiedades.Jwt jwt, EdjPropiedades.Refresh refresh,
                                         EdjPropiedades.Sesion sesion, List<String> errores) {
        if (refresh == null) {
            errores.add("edj.refresh es obligatorio");
        } else if (jwt != null && refresh.expiracionMinutos() <= jwt.expiracionMinutos()) {
            errores.add("edj.refresh.expiracion-minutos (" + refresh.expiracionMinutos()
                    + ") debe ser mayor que edj.jwt.expiracion-minutos (" + jwt.expiracionMinutos() + ")");
        }
        if (sesion == null) {
            errores.add("edj.sesion es obligatorio");
        } else if (sesion.duracionMaximaHoras() <= 0) {
            errores.add("edj.sesion.duracion-maxima-horas debe ser positivo (valor: " + sesion.duracionMaximaHoras() + ")");
        } else if (refresh != null && sesion.duracionMaxima().compareTo(refresh.vigencia()) < 0) {
            errores.add("edj.sesion.duracion-maxima-horas (" + sesion.duracionMaximaHoras()
                    + " h) debe ser mayor o igual que edj.refresh.expiracion-minutos (" + refresh.expiracionMinutos() + " min)");
        }
    }

    private static void validarAutenticacion(EdjPropiedades.Autenticacion autenticacion, List<String> errores) {
        if (autenticacion == null) {
            errores.add("edj.autenticacion es obligatorio");
            return;
        }
        if (autenticacion.tipo() == null || autenticacion.tipo().isBlank()) {
            errores.add("edj.autenticacion.tipo es obligatorio (valor admitido en esta fase: base-datos)");
        }
        if (autenticacion.dominioPorOmision() == null || autenticacion.dominioPorOmision().isBlank()) {
            errores.add("edj.autenticacion.dominio-por-omision es obligatorio");
        }
        if (autenticacion.pbkdf2Iteraciones() < ITERACIONES_PBKDF2_MINIMAS
                || autenticacion.pbkdf2Iteraciones() > Crypto.ITERACIONES_MAXIMAS) {
            errores.add("edj.autenticacion.pbkdf2-iteraciones debe estar entre " + ITERACIONES_PBKDF2_MINIMAS + " y "
                    + Crypto.ITERACIONES_MAXIMAS + " (valor: " + autenticacion.pbkdf2Iteraciones() + ")");
        }
        if (autenticacion.intentosMaximos() <= 0) {
            errores.add("edj.autenticacion.intentos-maximos debe ser positivo (valor: " + autenticacion.intentosMaximos() + ")");
        }
        if (autenticacion.ventanaBloqueoMinutos() <= 0) {
            errores.add("edj.autenticacion.ventana-bloqueo-minutos debe ser positivo (valor: "
                    + autenticacion.ventanaBloqueoMinutos() + ")");
        }
    }

    /**
     * Decodifica el secreto en Base64 estandar o Base64 URL. Lanza IllegalArgumentException si no es Base64;
     * el mensaje de la excepcion no se propaga (podria incluir fragmentos del valor).
     */
    static byte[] decodificarSecreto(String secreto) {
        String limpio = secreto.strip();
        try {
            return Base64.getDecoder().decode(limpio);
        } catch (IllegalArgumentException noEstandar) {
            return Base64.getUrlDecoder().decode(limpio);
        }
    }
}
