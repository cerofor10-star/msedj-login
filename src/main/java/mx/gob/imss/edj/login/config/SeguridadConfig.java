package mx.gob.imss.edj.login.config;

import jakarta.servlet.DispatcherType;
import mx.gob.imss.edj.login.helpers.EscritorRespuestaError;
import mx.gob.imss.edj.login.helpers.MensajesRespuesta;
import mx.gob.imss.edj.login.security.CodificadorContrasenas;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

/**
 * Spring Security solo aporta el PasswordEncoder y la cadena de filtros: API sin estado, sin formLogin, httpBasic
 * ni sesion HTTP. CSRF deshabilitado porque los tokens viajan en el cuerpo y en Authorization (no en cookies).
 * Los endpoints de autenticacion son publicos a nivel de filtro y validan el token en el servicio; health es
 * publico; todo lo demas se deniega.
 */
@Configuration(proxyBeanMethods = false)
public class SeguridadConfig {

    static final String[] ENDPOINTS_AUTENTICACION = {"/api/v1/auth/login", "/api/v1/auth/refresh",
            "/api/v1/auth/validar", "/api/v1/auth/me", "/api/v1/auth/logout"};
    /** Rutas de springdoc; solo responden cuando springdoc esta habilitado (perfil local). */
    static final String[] DOCUMENTACION = {"/v3/api-docs", "/v3/api-docs/**", "/swagger-ui", "/swagger-ui/**",
            "/swagger-ui.html"};
    private static final long CORS_MAX_AGE_SEGUNDOS = 3600;

    /** Hashes nuevos PBKDF2 institucional; valida pbkdf2_sha256$... y el heredado {bcrypt}... */
    @Bean
    public PasswordEncoder codificadorContrasenas(EdjPropiedades propiedades) {
        return new CodificadorContrasenas(propiedades.autenticacion().pbkdf2Iteraciones());
    }

    @Bean
    public SecurityFilterChain cadenaSeguridad(HttpSecurity http, AuthenticationEntryPoint puntoEntrada,
                                               AccessDeniedHandler accesoDenegado) throws Exception {
        return http
                .csrf(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .sessionManagement(sesion -> sesion.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .cors(Customizer.withDefaults())
                .exceptionHandling(errores -> errores.authenticationEntryPoint(puntoEntrada)
                        .accessDeniedHandler(accesoDenegado))
                .authorizeHttpRequests(reglas -> reglas
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(ENDPOINTS_AUTENTICACION).permitAll()
                        // Actuator publico: solo estan expuestos health, metrics e info (management.endpoints.web.exposure);
                        // cualquier otro endpoint de actuator no existe (404).
                        .requestMatchers("/actuator", "/actuator/**").permitAll()
                        .requestMatchers(DOCUMENTACION).permitAll()
                        .anyRequest().denyAll())
                .build();
    }

    /** 401 con sobre institucional (sin WWW-Authenticate de Basic ni pagina de login). */
    @Bean
    public AuthenticationEntryPoint puntoEntrada(EscritorRespuestaError escritor) {
        return (peticion, respuesta, ex) ->
                escritor.escribir(respuesta, HttpStatus.UNAUTHORIZED, MensajesRespuesta.NO_AUTENTICADO);
    }

    /** 403 con sobre institucional. */
    @Bean
    public AccessDeniedHandler accesoDenegado(EscritorRespuestaError escritor) {
        return (peticion, respuesta, ex) ->
                escritor.escribir(respuesta, HttpStatus.FORBIDDEN, MensajesRespuesta.NO_AUTORIZADO);
    }

    /** CORS para el frontend: solo los origenes de edj.cors.origenes-permitidos (vacio = ninguno). Spring Security lo busca por este nombre de bean. */
    @Bean
    public CorsConfigurationSource corsConfigurationSource(EdjPropiedades propiedades) {
        CorsConfiguration configuracion = new CorsConfiguration();
        configuracion.setAllowedOrigins(propiedades.cors().origenesPermitidos());
        configuracion.setAllowedMethods(List.of(HttpMethod.GET.name(), HttpMethod.POST.name(), HttpMethod.OPTIONS.name()));
        configuracion.setAllowedHeaders(List.of(HttpHeaders.AUTHORIZATION, HttpHeaders.CONTENT_TYPE, HttpHeaders.ACCEPT));
        configuracion.setAllowCredentials(false);
        configuracion.setMaxAge(CORS_MAX_AGE_SEGUNDOS);
        UrlBasedCorsConfigurationSource fuente = new UrlBasedCorsConfigurationSource();
        fuente.registerCorsConfiguration("/api/**", configuracion);
        return fuente;
    }
}
