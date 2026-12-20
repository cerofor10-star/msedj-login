package mx.gob.imss.edj.login.repository;

import mx.gob.imss.edj.login.entity.Usuario;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.Repository;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

/**
 * Acceso de solo lectura a edjt_usuario y a sus roles (reglas_backend.md seccion 14: un repositorio expone solo
 * las operaciones permitidas; este no tiene metodos de escritura).
 */
public interface UsuarioRepository extends Repository<Usuario, Long> {

    /** Resolucion por matricula exacta con bloqueo de la fila: serializa los intentos del mismo usuario. */
    @Query(value = "SELECT * FROM edjbdds.edjt_usuario WHERE num_matricula = :matricula FOR UPDATE",
            nativeQuery = true)
    Optional<Usuario> bloquearPorMatricula(@Param("matricula") String matricula);

    /** Resolucion por dominio y cuenta normalizados con bloqueo de la fila. */
    @Query(value = "SELECT * FROM edjbdds.edjt_usuario WHERE cve_dominio = :dominio AND cve_cuenta = :cuenta FOR UPDATE",
            nativeQuery = true)
    Optional<Usuario> bloquearPorCuenta(@Param("dominio") String dominio, @Param("cuenta") String cuenta);

    Optional<Usuario> findById(Long id);

    @Query(value = """
            SELECT r.cve_rol AS cveRol, r.ind_ambito_nacional AS ambitoNacional
            FROM edjbdds.edjt_usuario_rol ur
            JOIN edjbdds.edjc_rol r ON r.id_rol = ur.id_rol
            WHERE ur.id_usuario = :idUsuario AND ur.ind_activo AND r.ind_activo
            ORDER BY r.num_orden, r.cve_rol
            """, nativeQuery = true)
    List<RolActivo> buscarRolesActivos(@Param("idUsuario") Long idUsuario);
}
