package mx.gob.imss.edj.login.dto.request;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** Credenciales del login. toString no expone la contrasena. */
public record SolicitudLogin(
        @Schema(description = "Matricula, dominio\\cuenta o cuenta sin dominio (se usa metro)", example = "metro\\operativo.demo")
        @NotBlank @Size(max = SolicitudLogin.MAX_USUARIO) String usuario,
        @Schema(description = "Contrasena; maximo 128 caracteres", format = "password")
        @NotBlank @Size(max = SolicitudLogin.MAX_CONTRASENA) String contrasena) {

    public static final int MAX_USUARIO = 100;
    public static final int MAX_CONTRASENA = 128;

    @Override
    public String toString() {
        return "SolicitudLogin[usuario=***, contrasena=***]";
    }
}
