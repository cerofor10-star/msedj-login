package mx.gob.imss.edj.login.util;

import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

/** Instante actual con la precision de timestamptz de PostgreSQL (microsegundos), tomado del Clock inyectado. */
@Component
public class Reloj {

    private final Clock clock;

    public Reloj(Clock clock) {
        this.clock = clock;
    }

    public Instant ahora() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }
}
