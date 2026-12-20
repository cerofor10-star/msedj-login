package mx.gob.imss.edj.login.config;

import mx.gob.imss.edj.login.LoginApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Clock;
import java.time.ZoneId;

/**
 * Reloj unico del servicio. Todas las marcas de tiempo que se escriben o comparan (eventos, emision, expiracion,
 * revocacion, ultimo uso, control, iat/exp) salen de este bean y nunca de now()/DEFAULT de la base, para que
 * las pruebas puedan simular el paso del tiempo.
 */
@Configuration(proxyBeanMethods = false)
public class RelojConfig {

    @Bean
    public Clock relojSistema() {
        return Clock.system(ZoneId.of(LoginApplication.ZONA_HORARIA));
    }
}
