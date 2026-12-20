package mx.gob.imss.edj.login.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import mx.gob.imss.edj.login.config.EdjPropiedades;
import mx.gob.imss.edj.login.helpers.EscritorRespuestaError;
import mx.gob.imss.edj.login.helpers.MensajesRespuesta;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

/**
 * Limita el cuerpo de la peticion a edj.http.max-cuerpo-bytes (413 con sobre). Con Content-Length se decide sin
 * leer; con Transfer-Encoding (sin longitud declarada) se lee hasta el limite + 1 y, si cabe, se entrega el cuerpo
 * ya leido a la aplicacion. Nunca se registra el contenido.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class LimiteCuerpoFilter extends OncePerRequestFilter {

    private final int maximoBytes;
    private final EscritorRespuestaError escritor;

    public LimiteCuerpoFilter(EdjPropiedades propiedades, EscritorRespuestaError escritor) {
        this.maximoBytes = propiedades.http().maxCuerpoBytes();
        this.escritor = escritor;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest peticion, HttpServletResponse respuesta, FilterChain cadena)
            throws ServletException, IOException {
        if (peticion.getContentLengthLong() > maximoBytes) {
            rechazar(respuesta);
            return;
        }
        if (peticion.getContentLengthLong() < 0 && peticion.getHeader(HttpHeaders.TRANSFER_ENCODING) != null) {
            byte[] cuerpo = peticion.getInputStream().readNBytes(maximoBytes + 1);
            if (cuerpo.length > maximoBytes) {
                rechazar(respuesta);
                return;
            }
            cadena.doFilter(new CuerpoLeido(peticion, cuerpo), respuesta);
            return;
        }
        cadena.doFilter(peticion, respuesta);
    }

    private void rechazar(HttpServletResponse respuesta) throws IOException {
        respuesta.setHeader(HttpHeaders.CONNECTION, "close");
        escritor.escribir(respuesta, HttpStatus.CONTENT_TOO_LARGE, MensajesRespuesta.CONTENIDO_DEMASIADO_GRANDE);
    }

    /** Peticion con el cuerpo ya leido en memoria (como maximo maxCuerpoBytes). */
    static final class CuerpoLeido extends HttpServletRequestWrapper {

        private final byte[] cuerpo;

        CuerpoLeido(HttpServletRequest peticion, byte[] cuerpo) {
            super(peticion);
            this.cuerpo = cuerpo;
        }

        @Override
        public int getContentLength() {
            return cuerpo.length;
        }

        @Override
        public long getContentLengthLong() {
            return cuerpo.length;
        }

        @Override
        public ServletInputStream getInputStream() {
            return new FlujoEnMemoria(new ByteArrayInputStream(cuerpo));
        }

        @Override
        public BufferedReader getReader() {
            return new BufferedReader(new InputStreamReader(new ByteArrayInputStream(cuerpo), StandardCharsets.UTF_8));
        }
    }

    private static final class FlujoEnMemoria extends ServletInputStream {

        private final InputStream origen;
        private boolean terminado;

        FlujoEnMemoria(InputStream origen) {
            this.origen = origen;
        }

        @Override
        public int read() throws IOException {
            int dato = origen.read();
            terminado = dato < 0;
            return dato;
        }

        @Override
        public int read(byte[] destino, int desde, int longitud) throws IOException {
            int leidos = origen.read(destino, desde, longitud);
            terminado = leidos < 0;
            return leidos;
        }

        @Override
        public boolean isFinished() {
            return terminado;
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setReadListener(ReadListener oyente) {
            throw new UnsupportedOperationException("Lectura asincrona no soportada");
        }
    }
}
