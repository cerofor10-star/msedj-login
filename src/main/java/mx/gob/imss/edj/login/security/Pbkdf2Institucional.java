package mx.gob.imss.edj.login.security;

import mx.gob.imss.edj.login.util.Crypto;
import org.springframework.security.crypto.password.PasswordEncoder;

/** Adaptador PasswordEncoder sobre {@link Crypto}: formato principal pbkdf2_sha256$iter$sal$hash (sin {id}). */
public class Pbkdf2Institucional implements PasswordEncoder {

    private final int iteraciones;

    public Pbkdf2Institucional(int iteraciones) {
        this.iteraciones = iteraciones;
    }

    @Override
    public String encode(CharSequence contrasena) {
        return Crypto.hashPBKDF2_SHA256(contrasena.toString(), iteraciones);
    }

    @Override
    public boolean matches(CharSequence contrasena, String hash) {
        return contrasena != null && Crypto.matches(contrasena.toString(), hash);
    }
}
