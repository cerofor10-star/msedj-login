package mx.gob.imss.edj.login.repository;

import mx.gob.imss.edj.login.entity.EventoAcceso;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.Repository;
import org.springframework.data.repository.query.Param;

import java.time.Instant;

/** edjt_evento_acceso: solo insercion y la consulta del bloqueo por intentos (reglas_backend.md seccion 15). */
public interface EventoAccesoRepository extends Repository<EventoAcceso, Long> {

    EventoAcceso save(EventoAcceso evento);

    /**
     * LOGIN_FALLIDO del usuario posteriores a su ultimo LOGIN_OK y dentro de la ventana (posteriores a desde = ahora - ventana).
     * Usa ix_evento_acceso_usuario_tipo (id_usuario, tip_evento, stp_evento).
     */
    @Query(value = """
            SELECT count(*) FROM edjbdds.edjt_evento_acceso f
            WHERE f.id_usuario = :idUsuario AND f.tip_evento = 'LOGIN_FALLIDO'
              AND f.stp_evento > :desde
              AND f.stp_evento > COALESCE((SELECT max(o.stp_evento) FROM edjbdds.edjt_evento_acceso o
                                           WHERE o.id_usuario = :idUsuario AND o.tip_evento = 'LOGIN_OK'),
                                          '-infinity'::timestamptz)
            """, nativeQuery = true)
    long contarFallidosRecientes(@Param("idUsuario") Long idUsuario, @Param("desde") Instant desde);
}
