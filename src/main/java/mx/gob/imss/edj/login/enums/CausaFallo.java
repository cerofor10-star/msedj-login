package mx.gob.imss.edj.login.enums;

/** Causa real de un LOGIN_FALLIDO; se guarda en des_detalle y nunca se devuelve al cliente. */
public enum CausaFallo {
    NO_REGISTRADO,
    INACTIVO,
    TIPO_CUENTA,
    SIN_CONTRASENA,
    BLOQUEADO,
    CONTRASENA_INCORRECTA
}
