package mx.gob.imss.edj.login.util;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Console;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class HashContrasenaTest {

    private final ByteArrayOutputStream salida = new ByteArrayOutputStream();
    private final ByteArrayOutputStream errores = new ByteArrayOutputStream();

    private int ejecutar(String[] args, Console consola, String entrada) {
        return HashContrasena.ejecutar(args, consola, new ByteArrayInputStream(entrada.getBytes(StandardCharsets.UTF_8)),
                new PrintStream(salida, true, StandardCharsets.UTF_8), new PrintStream(errores, true, StandardCharsets.UTF_8));
    }

    private String salida() {
        return salida.toString(StandardCharsets.UTF_8).strip();
    }

    @Test
    void leeDeStdinEImprimePbkdf2ConIteracionesPorOmisionSinEcoDeLaContrasena() {
        assertThat(ejecutar(new String[0], null, "Clave.Stdin.2031\nsegunda")).isZero();
        assertThat(salida()).startsWith("pbkdf2_sha256$600000$");
        assertThat(Crypto.matches("Clave.Stdin.2031", salida())).isTrue();
        assertThat(salida.toString(StandardCharsets.UTF_8) + errores.toString(StandardCharsets.UTF_8))
                .doesNotContain("Clave.Stdin.2031");
    }

    @Test
    void leeDeLaConsolaSinEcoYAceptaIteraciones() {
        Console consola = mock(Console.class);
        when(consola.readPassword("Contrasena: ")).thenReturn("Clave.Consola".toCharArray());
        assertThat(ejecutar(new String[]{"--iteraciones=120000"}, consola, "")).isZero();
        assertThat(salida()).startsWith("pbkdf2_sha256$120000$");
        assertThat(Crypto.matches("Clave.Consola", salida())).isTrue();
    }

    @Test
    void entradaVaciaLargaOArgumentosInvalidosTerminanCon2() {
        Console consola = mock(Console.class);
        when(consola.readPassword("Contrasena: ")).thenReturn(null);
        assertThat(ejecutar(new String[0], consola, "")).isEqualTo(2);
        assertThat(ejecutar(new String[0], null, "")).isEqualTo(2);
        assertThat(ejecutar(new String[0], null, "   \n")).isEqualTo(2);
        assertThat(ejecutar(new String[0], null, "x".repeat(129))).isEqualTo(2);
        assertThat(ejecutar(new String[]{"--iteraciones=119999"}, null, "x")).isEqualTo(2);
        assertThat(ejecutar(new String[]{"--iteraciones=10000001"}, null, "x")).isEqualTo(2);
        assertThat(ejecutar(new String[]{"--iteraciones=abc"}, null, "x")).isEqualTo(2);
        assertThat(ejecutar(new String[]{"Clave.Como.Argumento"}, null, "x")).isEqualTo(2);
        assertThat(ejecutar(new String[]{"--iteraciones=120000", "otro"}, null, "x")).isEqualTo(2);
        assertThat(salida()).isEmpty();
        assertThat(errores.toString(StandardCharsets.UTF_8)).doesNotContain("Clave.Como.Argumento");
    }

    @Test
    void errorDeLecturaTerminaCon2() {
        InputStream fallida = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("sin entrada");
            }
        };
        int codigo = HashContrasena.ejecutar(new String[0], null, fallida, new PrintStream(salida), new PrintStream(errores));
        assertThat(codigo).isEqualTo(2);
        assertThat(errores.toString()).contains("No fue posible leer la contrasena");
    }
}
