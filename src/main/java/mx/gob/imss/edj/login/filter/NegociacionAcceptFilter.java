package mx.gob.imss.edj.login.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

/**
 * Negociacion de Accept segun RFC 9110 seccion 12.5.1 para la API (solo JSON): el rango MAS ESPECIFICO que
 * incluye application/json decide; si su peso es q=0 el cliente rechazo JSON y se responde 406 sin cuerpo.
 * Ejemplo: "application/json;q=0, *&#47;*;q=0.1" -> 406. Los demas casos (sin Accept, rangos compatibles con
 * q>0, ningun rango compatible o Accept mal formado) siguen la negociacion normal de Spring MVC.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
public class NegociacionAcceptFilter extends OncePerRequestFilter {

    @Override
    protected boolean shouldNotFilter(HttpServletRequest peticion) {
        return !peticion.getRequestURI().startsWith(peticion.getContextPath() + "/api/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest peticion, HttpServletResponse respuesta, FilterChain cadena)
            throws ServletException, IOException {
        if (jsonRechazado(peticion.getHeader(HttpHeaders.ACCEPT))) {
            respuesta.setStatus(HttpStatus.NOT_ACCEPTABLE.value());
            return;
        }
        cadena.doFilter(peticion, respuesta);
    }

    static boolean jsonRechazado(String accept) {
        if (accept == null || accept.isBlank()) {
            return false;
        }
        List<MediaType> rangos;
        try {
            rangos = MediaType.parseMediaTypes(accept);
        } catch (InvalidMediaTypeException malFormado) {
            return false;
        }
        MediaType decisivo = null;
        for (MediaType rango : rangos) {
            if (rango.includes(MediaType.APPLICATION_JSON)
                    && (decisivo == null || especificidad(rango) > especificidad(decisivo))) {
                decisivo = rango;
            }
        }
        return decisivo != null && decisivo.getQualityValue() == 0.0;
    }

    /** 0 = *&#47;*, 1 = tipo/* o sufijo comodin, 2 = tipo concreto. */
    private static int especificidad(MediaType rango) {
        if (rango.isWildcardType()) {
            return 0;
        }
        return rango.isWildcardSubtype() ? 1 : 2;
    }
}
