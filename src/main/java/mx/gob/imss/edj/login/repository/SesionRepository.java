package mx.gob.imss.edj.login.repository;

import mx.gob.imss.edj.login.entity.Sesion;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.Repository;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;

/**
 * edjt_sesion. Solo inserta sesiones nuevas y actualiza, por columna, la revocacion, el ultimo uso y el control
 * (N-03). Nunca cambia usuario, hash, expiracion ni la cadena de rotacion; nunca borra.
 */
public interface SesionRepository extends Repository<Sesion, Long> {

    /** Solo para sesiones nuevas (insercion). */
    Sesion save(Sesion sesion);

    Optional<Sesion> findById(Long id);

    @Query(value = "SELECT * FROM edjbdds.edjt_sesion WHERE des_hash_refresh_token = :hash FOR UPDATE",
            nativeQuery = true)
    Optional<Sesion> bloquearPorHash(@Param("hash") String hash);

    @Query(value = "SELECT * FROM edjbdds.edjt_sesion WHERE id_sesion = :id FOR UPDATE", nativeQuery = true)
    Optional<Sesion> bloquearPorId(@Param("id") Long id);

    /** true si la sesion ya fue rotada (otra sesion la tiene como anterior). */
    @Query(value = "SELECT EXISTS (SELECT 1 FROM edjbdds.edjt_sesion WHERE id_sesion_anterior = :id)",
            nativeQuery = true)
    boolean fueRotada(@Param("id") Long id);

    /** Primera sesion de la cadena (hacia atras por id_sesion_anterior): de ella sale el inicio del login original. */
    @Query(value = """
            WITH RECURSIVE atras AS (
                SELECT id_sesion, id_sesion_anterior FROM edjbdds.edjt_sesion WHERE id_sesion = :id
                UNION ALL
                SELECT s.id_sesion, s.id_sesion_anterior
                FROM edjbdds.edjt_sesion s JOIN atras a ON s.id_sesion = a.id_sesion_anterior
            )
            SELECT id_sesion FROM atras WHERE id_sesion_anterior IS NULL
            """, nativeQuery = true)
    Long primeraDeLaCadena(@Param("id") Long id);

    /** Revoca una sesion que aun no lo esta (no sobrescribe un motivo previo). */
    @Modifying
    @Query(value = """
            UPDATE edjbdds.edjt_sesion
            SET stp_revocacion = :ahora, des_motivo_revocacion = :motivo,
                stp_modificacion = :ahora, ref_usuario_modifica = :usuario
            WHERE id_sesion = :id AND stp_revocacion IS NULL
            """, nativeQuery = true)
    int revocar(@Param("id") Long id, @Param("motivo") String motivo, @Param("ahora") Instant ahora,
                @Param("usuario") String usuario);

    /** Revoca por rotacion y registra el ultimo uso del refresh token. */
    @Modifying
    @Query(value = """
            UPDATE edjbdds.edjt_sesion
            SET stp_revocacion = :ahora, des_motivo_revocacion = 'ROTACION', stp_ultimo_uso = :ahora,
                stp_modificacion = :ahora, ref_usuario_modifica = :usuario
            WHERE id_sesion = :id AND stp_revocacion IS NULL
            """, nativeQuery = true)
    int revocarPorRotacion(@Param("id") Long id, @Param("ahora") Instant ahora, @Param("usuario") String usuario);

    /**
     * Revoca toda la cadena de rotacion de la sesion (hacia atras y hacia adelante) con el motivo indicado, solo
     * en las sesiones aun no revocadas. Devuelve cuantas revoco.
     */
    @Modifying
    @Query(value = """
            WITH RECURSIVE atras AS (
                SELECT id_sesion, id_sesion_anterior FROM edjbdds.edjt_sesion WHERE id_sesion = :id
                UNION ALL
                SELECT s.id_sesion, s.id_sesion_anterior
                FROM edjbdds.edjt_sesion s JOIN atras a ON s.id_sesion = a.id_sesion_anterior
            ), adelante AS (
                SELECT id_sesion FROM atras WHERE id_sesion_anterior IS NULL
                UNION ALL
                SELECT s.id_sesion FROM edjbdds.edjt_sesion s JOIN adelante d ON s.id_sesion_anterior = d.id_sesion
            )
            UPDATE edjbdds.edjt_sesion
            SET stp_revocacion = :ahora, des_motivo_revocacion = :motivo,
                stp_modificacion = :ahora, ref_usuario_modifica = :usuario
            WHERE id_sesion IN (SELECT id_sesion FROM adelante) AND stp_revocacion IS NULL
            """, nativeQuery = true)
    int revocarCadena(@Param("id") Long id, @Param("motivo") String motivo, @Param("ahora") Instant ahora,
                      @Param("usuario") String usuario);
}
