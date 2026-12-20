package mx.gob.imss.edj.login.util;

import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Utilidad de linea de comandos (sin servidor web ni base de datos): lee una contrasena y escribe su hash
 * pbkdf2_sha256$600000$... (PBKDF2 institucional, {@link Crypto}) listo para edjt_usuario.cve_password. La contrasena se lee de la consola sin eco
 * (System.console().readPassword()) o, si no hay consola, de la primera linea de la entrada estandar; nunca se
 * acepta como argumento (quedaria en el historial y en la lista de procesos) ni se imprime.
 *
 * <p>Uso: {@code java -cp msedj-login.jar -Dloader.main=mx.gob.imss.edj.login.util.HashContrasena
 * org.springframework.boot.loader.launch.PropertiesLauncher [--iteraciones=600000]} (ver README).
 */
public final class HashContrasena {

    /** Igual que edj.autenticacion.pbkdf2-iteraciones de application.yml. */
    static final int ITERACIONES_POR_OMISION = 600_000;
    static final int MAX_CARACTERES = 128;
    private static final String OPCION_ITERACIONES = "--iteraciones=";

    private HashContrasena() {
    }

    public static void main(String[] args) {
        System.exit(ejecutar(args, System.console(), System.in, System.out, System.err));
    }

    /** Devuelve el codigo de salida: 0 correcto, 2 uso o entrada invalidos. */
    static int ejecutar(String[] args, Console consola, InputStream entrada, PrintStream salida, PrintStream errores) {
        int iteraciones;
        try {
            iteraciones = leerIteraciones(args);
        } catch (IllegalArgumentException ex) {
            errores.println("Uso: HashContrasena [--iteraciones=" + Crypto.ITERACIONES_COMPATIBLES + ".."
                    + Crypto.ITERACIONES_MAXIMAS + "]  (la contrasena se lee de la consola o de stdin)");
            return 2;
        }
        char[] contrasena;
        try {
            contrasena = leerContrasena(consola, entrada, errores);
        } catch (IOException ex) {
            errores.println("No fue posible leer la contrasena");
            return 2;
        }
        try {
            String texto = new String(contrasena);
            if (texto.isBlank()) {
                errores.println("La contrasena no puede estar vacia");
                return 2;
            }
            if (texto.length() > MAX_CARACTERES) {
                errores.println("La contrasena excede " + MAX_CARACTERES + " caracteres");
                return 2;
            }
            salida.println(Crypto.hashPBKDF2_SHA256(texto, iteraciones));
            return 0;
        } finally {
            Arrays.fill(contrasena, '\0');
        }
    }

    private static int leerIteraciones(String[] args) {
        if (args.length == 0) {
            return ITERACIONES_POR_OMISION;
        }
        if (args.length > 1 || !args[0].startsWith(OPCION_ITERACIONES)) {
            throw new IllegalArgumentException("argumentos");
        }
        int iteraciones = Integer.parseInt(args[0].substring(OPCION_ITERACIONES.length()));
        if (iteraciones < Crypto.ITERACIONES_COMPATIBLES || iteraciones > Crypto.ITERACIONES_MAXIMAS) {
            throw new IllegalArgumentException("iteraciones");
        }
        return iteraciones;
    }

    private static char[] leerContrasena(Console consola, InputStream entrada, PrintStream errores) throws IOException {
        if (consola != null) {
            char[] leida = consola.readPassword("Contrasena: ");
            return leida == null ? new char[0] : leida;
        }
        errores.println("Sin consola: se lee la contrasena de la primera linea de la entrada estandar");
        String linea = new BufferedReader(new InputStreamReader(entrada, StandardCharsets.UTF_8)).readLine();
        return linea == null ? new char[0] : linea.toCharArray();
    }
}
