package mx.gob.imss.edj.login.exception;

/** Fallo de refresh, me o logout (cualquier causa). La causa real va a la bitacora o al log, nunca al cliente. */
public class SesionNoValidaException extends RuntimeException {

    public SesionNoValidaException() {
        super("Sesion no valida", null, false, false);
    }
}
