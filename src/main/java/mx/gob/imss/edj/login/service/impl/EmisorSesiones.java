package mx.gob.imss.edj.login.service.impl;

import mx.gob.imss.edj.login.dto.response.RespuestaToken;
import mx.gob.imss.edj.login.entity.Sesion;
import mx.gob.imss.edj.login.entity.Usuario;
import mx.gob.imss.edj.login.enums.CausaFallo;
import mx.gob.imss.edj.login.repository.RolActivo;
import mx.gob.imss.edj.login.repository.SesionRepository;
import mx.gob.imss.edj.login.repository.UsuarioRepository;
import mx.gob.imss.edj.login.security.GeneradorRefreshToken;
import mx.gob.imss.edj.login.security.JwtServicio;
import mx.gob.imss.edj.login.security.PoliticaVigencias;
import mx.gob.imss.edj.login.service.ContextoSolicitud;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.List;

/**
 * Crea una sesion (login o rotacion) y emite sus tokens: refresh JWT con 32 min recortados al tope de la
 * sesion y JWT de 30 min con los roles activos vigentes, tambien recortado al tope.
 */
@Component
class EmisorSesiones {

    record Emision(Sesion sesion, RespuestaToken respuesta) {
    }

    private final UsuarioRepository usuarios;
    private final SesionRepository sesiones;
    private final GeneradorRefreshToken generador;
    private final JwtServicio jwt;
    private final PoliticaVigencias vigencias;

    EmisorSesiones(UsuarioRepository usuarios, SesionRepository sesiones, GeneradorRefreshToken generador,
                   JwtServicio jwt, PoliticaVigencias vigencias) {
        this.usuarios = usuarios;
        this.sesiones = sesiones;
        this.generador = generador;
        this.jwt = jwt;
        this.vigencias = vigencias;
    }

    /** Motivo por el que el usuario no puede tener sesion, o null si puede. */
    static CausaFallo causaNoElegible(Usuario usuario) {
        if (!usuario.isActivo()) {
            return CausaFallo.INACTIVO;
        }
        if (!usuario.esPersonal()) {
            return CausaFallo.TIPO_CUENTA;
        }
        if (!usuario.tieneContrasena()) {
            return CausaFallo.SIN_CONTRASENA;
        }
        return null;
    }

    /**
     * @param inicioLogin emision de la primera sesion de la cadena (en el login, ahora): define el tope de 12 h
     * @param idSesionAnterior sesion rotada, o null en el login
     */
    Emision emitir(Usuario usuario, Instant ahora, Instant inicioLogin, Long idSesionAnterior,
                   ContextoSolicitud contexto) {
        Instant tope = vigencias.tope(inicioLogin);
        List<RolActivo> rolesActivos = usuarios.buscarRolesActivos(usuario.getId());
        List<String> roles = rolesActivos.stream().map(RolActivo::getCveRol).toList();
        boolean ambitoNacional = rolesActivos.stream().anyMatch(RolActivo::getAmbitoNacional);

        Instant expiracionRefresh = vigencias.expiracionRefresh(ahora, tope);
        String refreshToken = jwt.emitirRefresh(usuario.getId(), generador.generar(), ahora, expiracionRefresh);
        Sesion sesion = sesiones.save(Sesion.nueva(usuario.getId(), GeneradorRefreshToken.hash(refreshToken), ahora,
                expiracionRefresh, idSesionAnterior, contexto.ip(), contexto.agenteUsuario(), usuario.cuentaCompleta()));

        Instant expiracionAcceso = vigencias.expiracionAcceso(ahora, tope);
        String tokenAcceso = jwt.emitir(usuario, roles, ambitoNacional, sesion.getId(), ahora, expiracionAcceso);
        return new Emision(sesion, new RespuestaToken(tokenAcceso, RespuestaToken.TIPO_BEARER,
                PoliticaVigencias.segundosEntre(ahora, expiracionAcceso), refreshToken,
                PoliticaVigencias.segundosEntre(ahora, expiracionRefresh)));
    }
}
