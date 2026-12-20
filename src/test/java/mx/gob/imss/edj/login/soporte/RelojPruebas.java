package mx.gob.imss.edj.login.soporte;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Reloj controlable y MONOTONO compartido por todas las pruebas de integracion: cada escenario empieza un dia
 * despues del anterior, de modo que los eventos de una prueba nunca caen en la ventana de bloqueo de otra.
 */
public final class RelojPruebas extends Clock {

    public static final RelojPruebas GLOBAL = new RelojPruebas(Instant.parse("2031-01-06T15:00:00Z"));
    private static final ZoneId ZONA = ZoneId.of("America/Mexico_City");

    private final AtomicReference<Instant> actual;

    public RelojPruebas(Instant inicio) {
        this.actual = new AtomicReference<>(inicio);
    }

    /** Salta al dia siguiente (siempre hacia adelante) y devuelve el nuevo instante. */
    public Instant nuevoEscenario() {
        return actual.updateAndGet(i -> i.plus(Duration.ofDays(1)));
    }

    public Instant avanzar(Duration duracion) {
        return actual.updateAndGet(i -> i.plus(duracion));
    }

    @Override
    public ZoneId getZone() {
        return ZONA;
    }

    @Override
    public Clock withZone(ZoneId zona) {
        throw new UnsupportedOperationException();
    }

    @Override
    public Instant instant() {
        return actual.get();
    }
}
