package mx.gob.imss.edj.login.service.impl;

import mx.gob.imss.edj.login.entity.Usuario;
import mx.gob.imss.edj.login.service.ValidadorCredenciales;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.UUID;

/**
 * Compara la contrasena contra edjt_usuario.cve_password (pbkdf2_sha256$... principal; {bcrypt}... heredado). El
 * hash ficticio es PBKDF2 con las iteraciones configuradas (formato principal), calculado al arrancar, para que una
 * cuenta inexistente, sin contrasena o bloqueada tarde lo mismo que una real.
 */
@Component
@ConditionalOnProperty(name = "edj.autenticacion.tipo", havingValue = "base-datos")
public class ValidadorCredencialesBaseDatos implements ValidadorCredenciales {

    private final PasswordEncoder codificador;
    private final String hashFicticio;

    public ValidadorCredencialesBaseDatos(PasswordEncoder codificador) {
        this.codificador = codificador;
        this.hashFicticio = codificador.encode(UUID.randomUUID().toString());
    }

    @Override
    public boolean validar(Usuario usuario, String contrasena) {
        if (usuario == null || !usuario.tieneContrasena()) {
            igualarTiempo(contrasena);
            return false;
        }
        // Formato desconocido o mal formado: el codificador responde false sin excepcion.
        return codificador.matches(contrasena, usuario.hashContrasena());
    }

    @Override
    public void igualarTiempo(String contrasena) {
        codificador.matches(contrasena, hashFicticio);
    }
}
