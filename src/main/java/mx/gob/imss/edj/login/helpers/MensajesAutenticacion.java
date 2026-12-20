package mx.gob.imss.edj.login.helpers;

/** Catalogo funcional aprobado (brief del responsable): mensajes publicos fijos y genericos. */
public final class MensajesAutenticacion {

    /** Todo fallo de login, sin distinguir la causa. */
    public static final String CREDENCIALES_INCORRECTAS = "Usuario o contraseña incorrectos";
    /** Todo fallo de refresh, me y logout. */
    public static final String SESION_NO_VALIDA = "Sesión no válida";

    private MensajesAutenticacion() {
    }
}
