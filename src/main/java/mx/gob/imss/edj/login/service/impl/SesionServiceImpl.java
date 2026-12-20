package mx.gob.imss.edj.login.service.impl;

import mx.gob.imss.edj.login.dto.response.RespuestaToken;
import mx.gob.imss.edj.login.dto.response.RespuestaValidacion;
import mx.gob.imss.edj.login.entity.Sesion;
import mx.gob.imss.edj.login.entity.Usuario;
import mx.gob.imss.edj.login.enums.MotivoRevocacion;
import mx.gob.imss.edj.login.enums.TipoEvento;
import mx.gob.imss.edj.login.exception.SesionNoValidaException;
import mx.gob.imss.edj.login.repository.SesionRepository;
import mx.gob.imss.edj.login.repository.UsuarioRepository;
import mx.gob.imss.edj.login.security.DatosTokenAcceso;
import mx.gob.imss.edj.login.security.GeneradorRefreshToken;
import mx.gob.imss.edj.login.security.JwtServicio;
import mx.gob.imss.edj.login.security.PoliticaVigencias;
import mx.gob.imss.edj.login.service.BitacoraAccesoService;
import mx.gob.imss.edj.login.service.ContextoSolicitud;
import mx.gob.imss.edj.login.service.SesionService;
import mx.gob.imss.edj.login.util.Reloj;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

/**
 * Renovacion (rotacion del refresh token con deteccion de reuso), validacion de tokens de acceso (solo lectura)
 * y cierre de sesion. Los fallos se confirman (noRollbackFor) para conservar revocaciones y eventos.
 */
@Service
public class SesionServiceImpl implements SesionService {

    private static final Logger LOG = LoggerFactory.getLogger(SesionServiceImpl.class);
    /** Limite de pasadas al revocar una cadena que otra transaccion podria seguir alargando. */
    static final int PASADAS_MAXIMAS_REVOCACION = 10;

    private final SesionRepository sesiones;
    private final UsuarioRepository usuarios;
    private final BitacoraAccesoService bitacora;
    private final EmisorSesiones emisor;
    private final JwtServicio jwt;
    private final PoliticaVigencias vigencias;
    private final Reloj reloj;
    private final Clock clock;

    public SesionServiceImpl(SesionRepository sesiones, UsuarioRepository usuarios, BitacoraAccesoService bitacora,
                             EmisorSesiones emisor, JwtServicio jwt, PoliticaVigencias vigencias, Reloj reloj,
                             Clock clock) {
        this.sesiones = sesiones;
        this.usuarios = usuarios;
        this.bitacora = bitacora;
        this.emisor = emisor;
        this.jwt = jwt;
        this.vigencias = vigencias;
        this.reloj = reloj;
        this.clock = clock;
    }

    @Override
    @Transactional(noRollbackFor = SesionNoValidaException.class)
    public RespuestaToken renovar(String refreshToken, ContextoSolicitud contexto) {
        Instant ahora = reloj.ahora();
        Long idUsuarioToken = jwt.verificarRefresh(refreshToken).orElseThrow(() -> {
            // Firma, emisor o tipo invalidos: no se consulta la base ni hay evento. El token nunca se escribe.
            LOG.warn("Refresh con un token que no es un refresh JWT valido del servicio");
            return new SesionNoValidaException();
        });
        Sesion sesion = sesiones.bloquearPorHash(GeneradorRefreshToken.hash(refreshToken))
                .filter(s -> s.getIdUsuario().equals(idUsuarioToken))
                .orElseThrow(() -> {
                    // Sin usuario ni sesion no hay evento que registrar. El token nunca se escribe en el log.
                    LOG.warn("Refresh con un token que no corresponde a ninguna sesion");
                    return new SesionNoValidaException();
                });
        Usuario usuario = usuarios.findById(sesion.getIdUsuario()).orElseThrow();
        String cuenta = usuario.cuentaCompleta();
        Instant inicioLogin = sesiones.findById(sesiones.primeraDeLaCadena(sesion.getId())).orElseThrow().getEmision();
        Instant tope = vigencias.tope(inicioLogin);

        MotivoRevocacion vencimiento = !ahora.isBefore(tope) ? MotivoRevocacion.DURACION_MAXIMA
                : !ahora.isBefore(sesion.getExpiracion()) ? MotivoRevocacion.VENCIDA : null;
        if (vencimiento != null) {
            if (!sesion.revocada()) {
                sesiones.revocar(sesion.getId(), vencimiento.name(), ahora, BitacoraAccesoService.ACTOR_SERVICIO);
                bitacora.registrar(TipoEvento.REVOCACION, usuario.getId(), cuenta, sesion.getId(), contexto,
                        vencimiento.name(), ahora, BitacoraAccesoService.ACTOR_SERVICIO);
            }
            LOG.info("Refresh rechazado id_sesion={} causa={}", sesion.getId(), vencimiento);
            throw new SesionNoValidaException();
        }
        if (sesion.revocada() || sesiones.fueRotada(sesion.getId())) {
            int revocadas = revocarCadena(sesion.getId(), ahora);
            bitacora.registrar(TipoEvento.REUSO_TOKEN, usuario.getId(), cuenta, sesion.getId(), contexto,
                    "SESIONES_REVOCADAS=" + revocadas, ahora, BitacoraAccesoService.ACTOR_SERVICIO);
            LOG.warn("Reuso de refresh token id_sesion={} sesiones_revocadas={}", sesion.getId(), revocadas);
            throw new SesionNoValidaException();
        }
        if (EmisorSesiones.causaNoElegible(usuario) != null) {
            String motivo = MotivoRevocacion.USUARIO_INACTIVO.name();
            sesiones.revocar(sesion.getId(), motivo, ahora, BitacoraAccesoService.ACTOR_SERVICIO);
            bitacora.registrar(TipoEvento.REVOCACION, usuario.getId(), cuenta, sesion.getId(), contexto, motivo, ahora,
                    BitacoraAccesoService.ACTOR_SERVICIO);
            LOG.info("Refresh rechazado id_sesion={} causa={}", sesion.getId(), motivo);
            throw new SesionNoValidaException();
        }
        sesiones.revocarPorRotacion(sesion.getId(), ahora, cuenta);
        EmisorSesiones.Emision emision = emisor.emitir(usuario, ahora, inicioLogin, sesion.getId(), contexto);
        bitacora.registrar(TipoEvento.REFRESH, usuario.getId(), cuenta, emision.sesion().getId(), contexto, null, ahora, cuenta);
        return emision.respuesta();
    }

    /** Revoca la cadena con motivo REUSO; repite si una rotacion concurrente agrego una sesion entre tanto. */
    private int revocarCadena(Long idSesion, Instant ahora) {
        int total = 0;
        for (int pasada = 0; pasada < PASADAS_MAXIMAS_REVOCACION; pasada++) {
            int revocadas = sesiones.revocarCadena(idSesion, MotivoRevocacion.REUSO.name(), ahora,
                    BitacoraAccesoService.ACTOR_SERVICIO);
            if (revocadas == 0) {
                break;
            }
            total += revocadas;
        }
        return total;
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<RespuestaValidacion> validar(String tokenAcceso) {
        Instant ahora = reloj.ahora();
        return jwt.verificar(tokenAcceso)
                .filter(datos -> sesionVigente(datos, ahora))
                .map(this::respuesta);
    }

    private boolean sesionVigente(DatosTokenAcceso datos, Instant ahora) {
        Optional<Sesion> sesion = sesiones.findById(datos.idSesion())
                .filter(s -> s.getIdUsuario().equals(datos.idUsuario()))
                .filter(s -> !s.revocada())
                .filter(s -> ahora.isBefore(s.getExpiracion()));
        return sesion.isPresent() && usuarios.findById(datos.idUsuario()).filter(Usuario::isActivo).isPresent();
    }

    private RespuestaValidacion respuesta(DatosTokenAcceso datos) {
        return new RespuestaValidacion(true, datos.idUsuario(), datos.cuenta(), datos.nombre(), datos.idOoad(),
                datos.roles(), datos.ambitoNacional(), datos.expira().atZone(clock.getZone()).toOffsetDateTime());
    }

    @Override
    @Transactional(noRollbackFor = SesionNoValidaException.class)
    public void cerrar(String tokenAcceso, String refreshToken, ContextoSolicitud contexto) {
        Instant ahora = reloj.ahora();
        DatosTokenAcceso datos = jwt.verificar(tokenAcceso).orElseThrow(SesionNoValidaException::new);
        Sesion sesion = sesiones.bloquearPorId(datos.idSesion())
                .filter(s -> s.getIdUsuario().equals(datos.idUsuario()))
                .orElseThrow(SesionNoValidaException::new);
        if (refreshToken != null
                && !GeneradorRefreshToken.mismoHash(GeneradorRefreshToken.hash(refreshToken), sesion.hashRefreshToken())) {
            // El refresh no es de esta sesion: se ignora y se cierra solo la sesion del token de acceso.
            LOG.debug("Logout con refresh token de otra sesion; se ignora id_sesion={}", sesion.getId());
        }
        if (sesion.revocada()) {
            return;
        }
        sesiones.revocar(sesion.getId(), MotivoRevocacion.LOGOUT.name(), ahora, datos.cuenta());
        bitacora.registrar(TipoEvento.LOGOUT, datos.idUsuario(), datos.cuenta(), sesion.getId(), contexto, null, ahora,
                datos.cuenta());
        LOG.info("Logout id_usuario={} id_sesion={}", datos.idUsuario(), sesion.getId());
    }
}
