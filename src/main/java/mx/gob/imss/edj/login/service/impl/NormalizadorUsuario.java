package mx.gob.imss.edj.login.service.impl;

import mx.gob.imss.edj.login.config.EdjPropiedades;
import org.springframework.stereotype.Component;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Normaliza el campo usuario del login (reglas_backend.md seccion 0 y 15):
 * matricula exacta (solo se quitan espacios al inicio y al final, sin cambiar mayusculas); dominio y cuenta en
 * minusculas y sin espacios; sin dominio se usa el dominio por omision (metro).
 */
@Component
class NormalizadorUsuario {

    private static final Pattern ESPACIOS = Pattern.compile("\\s+");
    private static final char SEPARADOR = '\\';

    private final String dominioPorOmision;

    NormalizadorUsuario(EdjPropiedades propiedades) {
        this.dominioPorOmision = sinEspaciosMinusculas(propiedades.autenticacion().dominioPorOmision());
    }

    UsuarioCapturado normalizar(String capturado) {
        String cuentaCompleta = sinEspaciosMinusculas(capturado);
        int separador = cuentaCompleta.indexOf(SEPARADOR);
        if (separador < 0) {
            return new UsuarioCapturado(capturado.strip(), dominioPorOmision, cuentaCompleta);
        }
        return new UsuarioCapturado(capturado.strip(), cuentaCompleta.substring(0, separador),
                cuentaCompleta.substring(separador + 1));
    }

    private static String sinEspaciosMinusculas(String texto) {
        return ESPACIOS.matcher(texto).replaceAll("").toLowerCase(Locale.ROOT);
    }
}
