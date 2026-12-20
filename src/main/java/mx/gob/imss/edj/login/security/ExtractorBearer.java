package mx.gob.imss.edj.login.security;

import java.util.Optional;

/** Extrae el token del encabezado Authorization: Bearer (esquema sin distinguir mayusculas, RFC 6750). */
public final class ExtractorBearer {

    public static final int LONGITUD_MAXIMA_TOKEN = 4096;
    private static final String ESQUEMA = "Bearer ";

    private ExtractorBearer() {
    }

    public static Optional<String> extraer(String encabezado) {
        if (encabezado == null || !encabezado.regionMatches(true, 0, ESQUEMA, 0, ESQUEMA.length())) {
            return Optional.empty();
        }
        String token = encabezado.substring(ESQUEMA.length()).strip();
        if (token.isEmpty() || token.length() > LONGITUD_MAXIMA_TOKEN) {
            return Optional.empty();
        }
        return Optional.of(token);
    }
}
