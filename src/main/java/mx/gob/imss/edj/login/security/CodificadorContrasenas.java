package mx.gob.imss.edj.login.security;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * Codificador de contrasenas del servicio.
 * <ul>
 *   <li>encode: PBKDF2 institucional ({@code pbkdf2_sha256$...}) con las iteraciones configuradas.</li>
 *   <li>matches: DelegatingPasswordEncoder; {@code {bcrypt}...} (heredado de los seeds demo) con BCrypt y los
 *       hashes sin {id} con el PBKDF2 institucional (setDefaultPasswordEncoderForMatches). Un formato
 *       desconocido, o BCrypt con mas de 72 bytes, es simplemente invalido (false, sin excepcion).</li>
 * </ul>
 */
public class CodificadorContrasenas implements PasswordEncoder {

    static final String ID_BCRYPT = "bcrypt";
    /** BCrypt solo procesa 72 bytes; Spring Security 7 rechaza contrasenas mas largas con excepcion. */
    static final int MAX_BYTES_BCRYPT = 72;

    private final PasswordEncoder principal;
    private final DelegatingPasswordEncoder validacion;

    public CodificadorContrasenas(int iteracionesPbkdf2) {
        this.principal = new Pbkdf2Institucional(iteracionesPbkdf2);
        this.validacion = new DelegatingPasswordEncoder(ID_BCRYPT, Map.of(ID_BCRYPT, new BCryptAcotado()));
        this.validacion.setDefaultPasswordEncoderForMatches(principal);
    }

    @Override
    public String encode(CharSequence contrasena) {
        return principal.encode(contrasena);
    }

    @Override
    public boolean matches(CharSequence contrasena, String hash) {
        return contrasena != null && hash != null && validacion.matches(contrasena, hash);
    }

    /** BCrypt que responde false (sin excepcion) a contrasenas de mas de 72 bytes UTF-8. */
    static final class BCryptAcotado implements PasswordEncoder {

        private final BCryptPasswordEncoder bcrypt = new BCryptPasswordEncoder();

        @Override
        public String encode(CharSequence contrasena) {
            throw new UnsupportedOperationException("Los hashes nuevos son PBKDF2");
        }

        @Override
        public boolean matches(CharSequence contrasena, String hash) {
            return contrasena.toString().getBytes(StandardCharsets.UTF_8).length <= MAX_BYTES_BCRYPT
                    && bcrypt.matches(contrasena, hash);
        }
    }
}
