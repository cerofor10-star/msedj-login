package mx.gob.imss.edj.login.soporte;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Base local de pruebas de integracion. Se crea UNA vez por JVM de pruebas a partir de los scripts estables del
 * repositorio (db/scripts estables/01_estructura.sql y 02_datos.sql, etiqueta bd-v1.7) y se borra al terminar.
 * Solo admite bases cuyo nombre empiece por edj_login_pruebas: nunca toca edj_juridico ni edj_pruebas.
 *
 * <p>Variables: EDJ_PRUEBAS_DB_URL (por omision jdbc:postgresql://localhost:5432/edj_login_pruebas),
 * EDJ_PRUEBAS_DB_USUARIO (postgres), EDJ_PRUEBAS_DB_CONTRASENA o PGPASSWORD (obligatoria, sin valor por omision),
 * EDJ_PRUEBAS_SCRIPTS (carpeta de los scripts estables; por omision ../db/scripts estables).
 */
public final class BaseDatosPruebas {

    private static final Pattern URL = Pattern.compile("^(jdbc:postgresql://[^/]+/)([A-Za-z0-9_]+)(\\?.*)?$");
    private static final Pattern NOMBRE_PERMITIDO = Pattern.compile("^edj_login_pruebas\\w*$");

    public static final String URL_PRUEBAS = variable("EDJ_PRUEBAS_DB_URL", "jdbc:postgresql://localhost:5432/edj_login_pruebas");
    public static final String USUARIO = variable("EDJ_PRUEBAS_DB_USUARIO", "postgres");

    private static boolean creada;

    private BaseDatosPruebas() {
    }

    public static String contrasena() {
        String valor = variable("EDJ_PRUEBAS_DB_CONTRASENA", System.getenv("PGPASSWORD"));
        if (valor == null || valor.isEmpty()) {
            throw new IllegalStateException("Defina EDJ_PRUEBAS_DB_CONTRASENA (o PGPASSWORD) para las pruebas de integracion");
        }
        return valor;
    }

    public static synchronized void asegurarCreada() {
        if (creada) {
            return;
        }
        Matcher partes = URL.matcher(URL_PRUEBAS);
        if (!partes.matches() || !NOMBRE_PERMITIDO.matcher(partes.group(2)).matches()) {
            throw new IllegalStateException("EDJ_PRUEBAS_DB_URL debe apuntar a una base edj_login_pruebas*");
        }
        String nombre = partes.group(2);
        String urlAdministracion = partes.group(1) + "postgres" + (partes.group(3) == null ? "" : partes.group(3));
        try {
            ejecutar(urlAdministracion, "DROP DATABASE IF EXISTS " + nombre + " WITH (FORCE)");
            ejecutar(urlAdministracion, "CREATE DATABASE " + nombre + " ENCODING 'UTF8' TEMPLATE template0");
            Path scripts = Path.of(variable("EDJ_PRUEBAS_SCRIPTS", "../db/scripts estables"));
            ejecutar(URL_PRUEBAS, leerScript(scripts.resolve("01_estructura.sql")));
            ejecutar(URL_PRUEBAS, leerScript(scripts.resolve("02_datos.sql")));
        } catch (SQLException | IOException ex) {
            throw new IllegalStateException("No fue posible preparar la base de pruebas " + nombre, ex);
        }
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                ejecutar(urlAdministracion, "DROP DATABASE IF EXISTS " + nombre + " WITH (FORCE)");
            } catch (SQLException ex) {
                System.err.println("No se pudo borrar la base de pruebas " + nombre + ": " + ex.getSQLState());
            }
        }, "borrar-" + nombre));
        creada = true;
    }

    /** Quita los metacomandos de psql (lineas que empiezan con \); el resto es SQL que ejecuta el driver. */
    private static String leerScript(Path archivo) throws IOException {
        return Files.readAllLines(archivo, StandardCharsets.UTF_8).stream()
                .filter(linea -> !linea.stripLeading().startsWith("\\"))
                .collect(Collectors.joining("\n"));
    }

    private static void ejecutar(String url, String sql) throws SQLException {
        try (Connection conexion = DriverManager.getConnection(url, USUARIO, contrasena());
             Statement sentencia = conexion.createStatement()) {
            sentencia.execute(sql);
        }
    }

    private static String variable(String nombre, String porOmision) {
        String valor = System.getenv(nombre);
        return valor == null || valor.isBlank() ? porOmision : valor;
    }
}
