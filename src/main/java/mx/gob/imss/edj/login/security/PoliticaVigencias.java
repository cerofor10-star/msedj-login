package mx.gob.imss.edj.login.security;

import mx.gob.imss.edj.login.config.EdjPropiedades;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;

/**
 * Vigencias: acceso 30 min, refresh 32 min y duracion maxima de 12 h desde el login original (valores de
 * application.yml). Ningun token vence despues del tope de la sesion: las rotaciones no lo extienden.
 */
@Component
public class PoliticaVigencias {

    private final Duration acceso;
    private final Duration refresh;
    private final Duration duracionMaxima;

    public PoliticaVigencias(EdjPropiedades propiedades) {
        this.acceso = propiedades.jwt().vigencia();
        this.refresh = propiedades.refresh().vigencia();
        this.duracionMaxima = propiedades.sesion().duracionMaxima();
    }

    /** Instante en que termina la sesion, contado desde la emision de la primera sesion de la cadena. */
    public Instant tope(Instant inicioLogin) {
        return inicioLogin.plus(duracionMaxima);
    }

    public Instant expiracionAcceso(Instant ahora, Instant tope) {
        return menor(ahora.plus(acceso), tope);
    }

    public Instant expiracionRefresh(Instant ahora, Instant tope) {
        return menor(ahora.plus(refresh), tope);
    }

    public static long segundosEntre(Instant desde, Instant hasta) {
        return Duration.between(desde, hasta).toSeconds();
    }

    private static Instant menor(Instant a, Instant b) {
        return a.isBefore(b) ? a : b;
    }
}
