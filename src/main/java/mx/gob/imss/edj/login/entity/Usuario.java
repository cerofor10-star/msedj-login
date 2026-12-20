package mx.gob.imss.edj.login.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.Immutable;

/**
 * Vista de solo lectura de edjbdds.edjt_usuario con las columnas que necesita la autenticacion.
 * Este servicio nunca inserta ni actualiza usuarios (@Immutable) y jamas escribe cve_password
 * (insertable=false, updatable=false; reglas_backend.md, seccion 15).
 */
@Entity
@Immutable
@Table(name = "edjt_usuario", schema = "edjbdds")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class Usuario {

    public static final String TIPO_PERSONAL = "PERSONAL";

    @Id
    @Column(name = "id_usuario", insertable = false, updatable = false)
    private Long id;

    @Column(name = "tip_cuenta", insertable = false, updatable = false)
    private String tipoCuenta;

    @Column(name = "cve_dominio", insertable = false, updatable = false)
    private String dominio;

    @Column(name = "cve_cuenta", insertable = false, updatable = false)
    private String cuenta;

    @Column(name = "nom_usuario", insertable = false, updatable = false)
    private String nombre;

    @Column(name = "id_ooad", insertable = false, updatable = false)
    private Long idOoad;

    @Column(name = "ind_activo", insertable = false, updatable = false)
    private boolean activo;

    /** Hash pbkdf2_sha256$... (principal) o {bcrypt}... (heredado). Nunca se devuelve ni se registra. */
    @Getter(AccessLevel.NONE)
    @Column(name = "cve_password", insertable = false, updatable = false)
    private String hashContrasena;

    /** Cuenta institucional dominio\cuenta (columnas ref_usuario_* y des_cuenta_intentada). */
    public String cuentaCompleta() {
        return dominio + "\\" + cuenta;
    }

    public boolean esPersonal() {
        return TIPO_PERSONAL.equals(tipoCuenta);
    }

    public boolean tieneContrasena() {
        return hashContrasena != null && !hashContrasena.isBlank();
    }

    /** Solo para el validador de credenciales de base de datos. */
    public String hashContrasena() {
        return hashContrasena;
    }

    @Override
    public String toString() {
        // Sin hash de contrasena ni datos personales.
        return "Usuario[id=" + id + "]";
    }
}
