package mx.gob.imss.edj.login.enums;

/** Valores admitidos por el CHECK ck_evento_acceso_tipo de edjt_evento_acceso. */
public enum TipoEvento {
    LOGIN_OK,
    LOGIN_FALLIDO,
    LOGOUT,
    REFRESH,
    REVOCACION,
    REUSO_TOKEN
}
