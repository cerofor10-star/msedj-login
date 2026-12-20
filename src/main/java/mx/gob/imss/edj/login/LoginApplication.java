package mx.gob.imss.edj.login;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

import java.util.TimeZone;

/** Punto de entrada de msedj-login (autenticacion del portal juridico EDJ). */
@SpringBootApplication
@ConfigurationPropertiesScan
public class LoginApplication {

    /** Zona horaria del sistema juridico; tambien se fija en Jackson, Hibernate y la sesion de BD (application.yml). */
    public static final String ZONA_HORARIA = "America/Mexico_City";

    public static void main(String[] args) {
        TimeZone.setDefault(TimeZone.getTimeZone(ZONA_HORARIA));
        SpringApplication.run(LoginApplication.class, args);
    }
}
