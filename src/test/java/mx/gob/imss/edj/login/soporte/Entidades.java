package mx.gob.imss.edj.login.soporte;

import mx.gob.imss.edj.login.entity.Usuario;
import org.springframework.test.util.ReflectionTestUtils;

import java.lang.reflect.Constructor;

/** Construye entidades de solo lectura para pruebas unitarias (sin base de datos). */
public final class Entidades {

    private Entidades() {
    }

    public static Usuario usuario(long id, String tipo, boolean activo, String hash) {
        try {
            Constructor<Usuario> constructor = Usuario.class.getDeclaredConstructor();
            constructor.setAccessible(true);
            Usuario usuario = constructor.newInstance();
            ReflectionTestUtils.setField(usuario, "id", id);
            ReflectionTestUtils.setField(usuario, "tipoCuenta", tipo);
            ReflectionTestUtils.setField(usuario, "dominio", "metro");
            ReflectionTestUtils.setField(usuario, "cuenta", "unitaria");
            ReflectionTestUtils.setField(usuario, "nombre", "Usuario Unitario");
            ReflectionTestUtils.setField(usuario, "idOoad", 7L);
            ReflectionTestUtils.setField(usuario, "activo", activo);
            ReflectionTestUtils.setField(usuario, "hashContrasena", hash);
            return usuario;
        } catch (ReflectiveOperationException ex) {
            throw new IllegalStateException(ex);
        }
    }
}
