package mx.gob.imss.edj.login.exception;

/** Fallo de login (cualquier causa). La causa real se registra en edjt_evento_acceso, nunca en la respuesta. */
public class CredencialesInvalidasException extends RuntimeException {

    public CredencialesInvalidasException() {
        super("Credenciales invalidas", null, false, false);
    }
}
