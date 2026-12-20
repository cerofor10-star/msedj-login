package mx.gob.imss.edj.login.repository;

/** Proyeccion de un rol activo del usuario (alias exactos de la consulta nativa). */
public interface RolActivo {

    String getCveRol();

    Boolean getAmbitoNacional();
}
