package mx.gob.imss.edj.login.service;

import mx.gob.imss.edj.login.entity.Usuario;

/**
 * Puerto de validacion de credenciales. Esta fase tiene una sola implementacion (base de datos, propiedad
 * edj.autenticacion.tipo=base-datos); una futura implementacion LDAP se agrega como otro bean condicionado a
 * edj.autenticacion.tipo=ldap, sin tocar el resto del servicio (ver README).
 */
public interface ValidadorCredenciales {

    /** true si la contrasena corresponde al usuario ya resuelto, activo y PERSONAL. */
    boolean validar(Usuario usuario, String contrasena);

    /**
     * Consume el mismo tiempo que una validacion real sin comparar contra ninguna credencial verdadera. Se usa
     * cuando la cuenta no existe, no puede iniciar sesion o esta bloqueada, para no revelarlo por el tiempo.
     */
    void igualarTiempo(String contrasena);
}
