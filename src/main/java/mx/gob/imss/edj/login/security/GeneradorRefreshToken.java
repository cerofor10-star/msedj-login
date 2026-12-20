package mx.gob.imss.edj.login.security;

import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Piezas del refresh token JWT (lo emite {@link JwtServicio#emitirRefresh}): su {@code jti}, 256 bits de
 * SecureRandom en Base64 URL sin relleno, y el SHA-256 hexadecimal del JWT completo, que es lo unico que se guarda
 * en la base (64 caracteres en minusculas, CHECK ck_sesion_hash). Buscar la sesion por ese hash es seguro: el JWT
 * contiene un valor aleatorio de 256 bits y una firma HMAC, de modo que el hash no permite adivinarlo ni filtra
 * tiempos utiles.
 */
@Component
public class GeneradorRefreshToken {

    public static final int BYTES_ALEATORIOS = 32;

    private final SecureRandom aleatorio = new SecureRandom();

    /** Identificador aleatorio ({@code jti}) del refresh token. */
    public String generar() {
        byte[] bytes = new byte[BYTES_ALEATORIOS];
        aleatorio.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static String hash(String token) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            // SHA-256 es obligatorio en toda JVM (Java SE, MessageDigest); no deberia ocurrir.
            throw new IllegalStateException("SHA-256 no disponible", ex);
        }
    }

    /** Comparacion en tiempo constante de dos hashes hexadecimales. */
    public static boolean mismoHash(String hashA, String hashB) {
        return MessageDigest.isEqual(hashA.getBytes(StandardCharsets.US_ASCII), hashB.getBytes(StandardCharsets.US_ASCII));
    }
}
