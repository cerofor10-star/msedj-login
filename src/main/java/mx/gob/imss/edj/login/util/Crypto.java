package mx.gob.imss.edj.login.util;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * Hash de contrasenas PBKDF2WithHmacSHA256, intercambiable con mspua-usuarios.
 *
 * <p>ORIGEN: copia de {@code mx.gob.imss.mspua.util.Crypto} (proyecto mspua-usuarios, ECSUS). Se conserva la API
 * publica ({@code hashPBKDF2_SHA256(String)}, {@code matches(String, String)}) y el formato
 * {@code pbkdf2_sha256$<iteraciones>$<salBase64Url>$<hashBase64Url>} (sal de 16 bytes, clave de 256 bits).
 *
 * <p>CAMBIOS respecto al original:
 * <ol>
 *   <li>Corrige un error: el original generaba {@code iter$sal$hash} SIN el prefijo {@code pbkdf2_sha256$},
 *       mientras que {@code matches} exige 4 partes con ese prefijo, de modo que ningun hash validaba.</li>
 *   <li>Sobrecarga {@code hashPBKDF2_SHA256(String, int)}; la version sin iteraciones conserva 120000.</li>
 *   <li>{@code matches} devuelve false (sin excepcion) ante null, formato invalido, Base64 invalido, iteraciones no
 *       numericas o fuera de [{@value #ITERACIONES_MINIMAS}, {@value #ITERACIONES_MAXIMAS}] (evita abuso de CPU
 *       con un hash manipulado) y longitudes de sal o clave distintas a las del formato.</li>
 *   <li>Limpia el char[] de la contrasena y llama a {@code PBEKeySpec.clearPassword()}.</li>
 *   <li>Comparacion en tiempo constante con {@code MessageDigest.isEqual}.</li>
 * </ol>
 */
public final class Crypto {

    public static final String PREFIJO = "pbkdf2_sha256";
    public static final int ITERACIONES_COMPATIBLES = 120_000;
    public static final int ITERACIONES_MINIMAS = 10_000;
    public static final int ITERACIONES_MAXIMAS = 10_000_000;
    private static final SecureRandom RNG = new SecureRandom();
    private static final int SALT_BYTES = 16;
    private static final int KEY_BITS = 256;
    private static final int KEY_BYTES = KEY_BITS / Byte.SIZE;
    private static final String SEPARADOR = "$";

    private Crypto() {
    }

    /** Hash con 120000 iteraciones (compatibilidad con mspua-usuarios). */
    public static String hashPBKDF2_SHA256(String password) {
        return hashPBKDF2_SHA256(password, ITERACIONES_COMPATIBLES);
    }

    public static String hashPBKDF2_SHA256(String password, int iteraciones) {
        if (password == null || iteraciones < ITERACIONES_MINIMAS || iteraciones > ITERACIONES_MAXIMAS) {
            throw new IllegalArgumentException("Contrasena nula o iteraciones fuera de rango");
        }
        byte[] salt = new byte[SALT_BYTES];
        RNG.nextBytes(salt);
        byte[] dk = pbkdf2(password, salt, iteraciones);
        Base64.Encoder codificador = Base64.getUrlEncoder().withoutPadding();
        return PREFIJO + SEPARADOR + iteraciones + SEPARADOR + codificador.encodeToString(salt) + SEPARADOR
                + codificador.encodeToString(dk);
    }

    public static boolean matches(String password, String stored) {
        if (password == null || stored == null) {
            return false;
        }
        String[] parts = stored.split("\\$", -1);
        if (parts.length != 4 || !PREFIJO.equals(parts[0])) {
            return false;
        }
        try {
            int iters = Integer.parseInt(parts[1]);
            byte[] salt = Base64.getUrlDecoder().decode(parts[2]);
            byte[] expected = Base64.getUrlDecoder().decode(parts[3]);
            if (iters < ITERACIONES_MINIMAS || iters > ITERACIONES_MAXIMAS || salt.length != SALT_BYTES
                    || expected.length != KEY_BYTES) {
                return false;
            }
            return MessageDigest.isEqual(expected, pbkdf2(password, salt, iters));
        } catch (IllegalArgumentException malFormado) {
            // NumberFormatException (iteraciones) o Base64 invalido: hash no valido, sin propagar detalles.
            return false;
        }
    }

    private static byte[] pbkdf2(String password, byte[] salt, int iters) {
        char[] caracteres = password.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(caracteres, salt, iters, KEY_BITS);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            // PBKDF2WithHmacSHA256 es obligatorio en Java SE; no deberia ocurrir.
            throw new IllegalStateException("Error PBKDF2", e);
        } finally {
            spec.clearPassword();
            Arrays.fill(caracteres, '\0');
        }
    }
}
