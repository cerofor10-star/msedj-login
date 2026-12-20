package mx.gob.imss.edj.login.util;

/** Utilidades de texto sin reglas de negocio. */
public final class Textos {

    private Textos() {
    }

    /** Recorta al maximo de caracteres de la columna destino; null se conserva. */
    public static String truncar(String valor, int maximo) {
        if (valor == null || valor.length() <= maximo) {
            return valor;
        }
        return valor.substring(0, maximo);
    }
}
