package mx.gob.imss.edj.login.service.impl;

import mx.gob.imss.edj.login.config.EdjPropiedades;
import mx.gob.imss.edj.login.dto.request.SolicitudLogin;
import mx.gob.imss.edj.login.dto.response.RespuestaToken;
import mx.gob.imss.edj.login.entity.Sesion;
import mx.gob.imss.edj.login.entity.Usuario;
import mx.gob.imss.edj.login.enums.CausaFallo;
import mx.gob.imss.edj.login.enums.TipoEvento;
import mx.gob.imss.edj.login.exception.CredencialesInvalidasException;
import mx.gob.imss.edj.login.repository.EventoAccesoRepository;
import mx.gob.imss.edj.login.repository.UsuarioRepository;
import mx.gob.imss.edj.login.service.AutenticacionService;
import mx.gob.imss.edj.login.service.BitacoraAccesoService;
import mx.gob.imss.edj.login.service.ContextoSolicitud;
import mx.gob.imss.edj.login.service.ValidadorCredenciales;
import mx.gob.imss.edj.login.util.Reloj;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Login en una sola transaccion (reglas_backend.md seccion 15):
 * resolver y bloquear la fila del usuario (FOR UPDATE), revisar el bloqueo por intentos, comparar la contrasena,
 * registrar el resultado en edjt_evento_acceso y, si es correcto, crear la sesion y emitir los tokens.
 * Los fallos se confirman (noRollbackFor) para que el LOGIN_FALLIDO quede registrado aunque se responda 401.
 */
@Service
public class AutenticacionServiceImpl implements AutenticacionService {

    private static final Logger LOG = LoggerFactory.getLogger(AutenticacionServiceImpl.class);

    private final UsuarioRepository usuarios;
    private final EventoAccesoRepository eventos;
    private final ValidadorCredenciales validador;
    private final BitacoraAccesoService bitacora;
    private final EmisorSesiones emisor;
    private final NormalizadorUsuario normalizador;
    private final Reloj reloj;
    private final int intentosMaximos;
    private final Duration ventanaBloqueo;

    public AutenticacionServiceImpl(UsuarioRepository usuarios, EventoAccesoRepository eventos,
                                    ValidadorCredenciales validador,
                                    BitacoraAccesoService bitacora, EmisorSesiones emisor,
                                    NormalizadorUsuario normalizador, Reloj reloj, EdjPropiedades propiedades) {
        this.usuarios = usuarios;
        this.eventos = eventos;
        this.validador = validador;
        this.bitacora = bitacora;
        this.emisor = emisor;
        this.normalizador = normalizador;
        this.reloj = reloj;
        this.intentosMaximos = propiedades.autenticacion().intentosMaximos();
        this.ventanaBloqueo = propiedades.autenticacion().ventanaBloqueo();
    }

    @Override
    @Transactional(noRollbackFor = CredencialesInvalidasException.class)
    public RespuestaToken login(SolicitudLogin solicitud, ContextoSolicitud contexto) {
        Instant ahora = reloj.ahora();
        UsuarioCapturado capturado = normalizador.normalizar(solicitud.usuario());
        Optional<Usuario> resuelto = usuarios.bloquearPorMatricula(capturado.matricula())
                .or(() -> usuarios.bloquearPorCuenta(capturado.dominio(), capturado.cuenta()));
        if (resuelto.isEmpty()) {
            validador.igualarTiempo(solicitud.contrasena());
            throw fallo(null, capturado.cuentaCompleta(), CausaFallo.NO_REGISTRADO, contexto, ahora);
        }
        Usuario usuario = resuelto.get();
        CausaFallo noElegible = EmisorSesiones.causaNoElegible(usuario);
        if (noElegible != null) {
            validador.igualarTiempo(solicitud.contrasena());
            throw fallo(usuario, usuario.cuentaCompleta(), noElegible, contexto, ahora);
        }
        if (eventos.contarFallidosRecientes(usuario.getId(), ahora.minus(ventanaBloqueo)) >= intentosMaximos) {
            // Se rechaza sin comparar contra la contrasena real; el tiempo se iguala con el hash ficticio.
            validador.igualarTiempo(solicitud.contrasena());
            throw fallo(usuario, usuario.cuentaCompleta(), CausaFallo.BLOQUEADO, contexto, ahora);
        }
        if (!validador.validar(usuario, solicitud.contrasena())) {
            throw fallo(usuario, usuario.cuentaCompleta(), CausaFallo.CONTRASENA_INCORRECTA, contexto, ahora);
        }
        String cuenta = usuario.cuentaCompleta();
        EmisorSesiones.Emision emision = emisor.emitir(usuario, ahora, ahora, null, contexto);
        Sesion sesion = emision.sesion();
        bitacora.registrar(TipoEvento.LOGIN_OK, usuario.getId(), cuenta, sesion.getId(), contexto, null, ahora, cuenta);
        LOG.info("Login correcto id_usuario={} id_sesion={}", usuario.getId(), sesion.getId());
        return emision.respuesta();
    }

    private CredencialesInvalidasException fallo(Usuario usuario, String cuentaIntentada, CausaFallo causa,
                                                 ContextoSolicitud contexto, Instant ahora) {
        Long idUsuario = usuario == null ? null : usuario.getId();
        String actor = usuario == null ? BitacoraAccesoService.ACTOR_SERVICIO : usuario.cuentaCompleta();
        bitacora.registrar(TipoEvento.LOGIN_FALLIDO, idUsuario, cuentaIntentada, null, contexto, causa.name(), ahora, actor);
        LOG.info("Login fallido id_usuario={} causa={}", idUsuario, causa);
        return new CredencialesInvalidasException();
    }
}
