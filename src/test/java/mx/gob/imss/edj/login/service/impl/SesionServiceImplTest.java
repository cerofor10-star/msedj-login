package mx.gob.imss.edj.login.service.impl;

import mx.gob.imss.edj.login.entity.Sesion;
import mx.gob.imss.edj.login.enums.TipoEvento;
import mx.gob.imss.edj.login.exception.SesionNoValidaException;
import mx.gob.imss.edj.login.repository.SesionRepository;
import mx.gob.imss.edj.login.repository.UsuarioRepository;
import mx.gob.imss.edj.login.security.GeneradorRefreshToken;
import mx.gob.imss.edj.login.security.JwtServicio;
import mx.gob.imss.edj.login.security.PoliticaVigencias;
import mx.gob.imss.edj.login.service.BitacoraAccesoService;
import mx.gob.imss.edj.login.service.ContextoSolicitud;
import mx.gob.imss.edj.login.soporte.Entidades;
import mx.gob.imss.edj.login.soporte.RelojPruebas;
import mx.gob.imss.edj.login.util.Reloj;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Revocacion de la cadena por reuso cuando una rotacion concurrente la alarga mientras se revoca (dificil de
 * provocar de forma determinista contra la base): se repite hasta que no quedan sesiones vigentes, con limite.
 */
class SesionServiceImplTest {

    private static final Instant AHORA = Instant.parse("2031-05-01T12:00:00Z");
    private final SesionRepository sesiones = mock(SesionRepository.class);
    private final UsuarioRepository usuarios = mock(UsuarioRepository.class);
    private final BitacoraAccesoService bitacora = mock(BitacoraAccesoService.class);
    private final PoliticaVigencias vigencias = mock(PoliticaVigencias.class);
    private final RelojPruebas reloj = new RelojPruebas(AHORA);
    private final JwtServicio jwt = mock(JwtServicio.class);
    private final SesionServiceImpl servicio = new SesionServiceImpl(sesiones, usuarios, bitacora, mock(EmisorSesiones.class),
            jwt, vigencias, new Reloj(reloj), reloj);

    @Test
    void refreshQueNoEsJwtValidoNoConsultaLaBase() {
        when(jwt.verificarRefresh("r")).thenReturn(Optional.empty());
        assertThatThrownBy(() -> servicio.renovar("r", new ContextoSolicitud(null, null)))
                .isInstanceOf(SesionNoValidaException.class);
        verify(sesiones, never()).bloquearPorHash(anyString());
        verifyNoInteractions(bitacora);
    }

    @Test
    void refreshDeOtroUsuarioQueElDeLaSesionSeRechazaSinEventos() {
        sesionReusada();
        when(jwt.verificarRefresh("r")).thenReturn(Optional.of(10L));
        assertThatThrownBy(() -> servicio.renovar("r", new ContextoSolicitud(null, null)))
                .isInstanceOf(SesionNoValidaException.class);
        verify(sesiones, never()).revocarCadena(anyLong(), anyString(), any(), anyString());
        verifyNoInteractions(bitacora);
    }

    @Test
    void sesionRotadaAunqueNoFigureRevocadaTambienEsReuso() {
        sesionReusada();
        Sesion sesion = sesiones.bloquearPorHash("x").orElseThrow();
        ReflectionTestUtils.setField(sesion, "revocacion", null);
        when(sesiones.fueRotada(100L)).thenReturn(true);
        when(sesiones.revocarCadena(anyLong(), anyString(), any(), anyString())).thenReturn(0);
        assertThatThrownBy(() -> servicio.renovar("r", new ContextoSolicitud(null, null)))
                .isInstanceOf(SesionNoValidaException.class);
        verify(bitacora).registrar(eq(TipoEvento.REUSO_TOKEN), eq(9L), any(), eq(100L), any(),
                eq("SESIONES_REVOCADAS=0"), eq(AHORA), eq("msedj-login"));
    }

    private void sesionReusada() {
        Sesion sesion = Sesion.nueva(9L, GeneradorRefreshToken.hash("r"), AHORA.minusSeconds(60), AHORA.plusSeconds(600), null,
                null, null, "metro\\unitaria");
        ReflectionTestUtils.setField(sesion, "id", 100L);
        ReflectionTestUtils.setField(sesion, "revocacion", AHORA.minusSeconds(30));
        when(sesiones.bloquearPorHash(anyString())).thenReturn(Optional.of(sesion));
        when(sesiones.primeraDeLaCadena(100L)).thenReturn(100L);
        when(sesiones.findById(100L)).thenReturn(Optional.of(sesion));
        when(usuarios.findById(9L)).thenReturn(Optional.of(Entidades.usuario(9, "PERSONAL", true, "h")));
        when(vigencias.tope(any())).thenReturn(AHORA.plus(Duration.ofHours(11)));
        when(jwt.verificarRefresh("r")).thenReturn(Optional.of(9L));
    }

    @Test
    void repiteLaRevocacionMientrasAparezcanSesionesNuevasEnLaCadena() {
        sesionReusada();
        when(sesiones.revocarCadena(eq(100L), eq("REUSO"), any(), eq("msedj-login"))).thenReturn(1, 1, 0);
        assertThatThrownBy(() -> servicio.renovar("r", new ContextoSolicitud(null, null)))
                .isInstanceOf(SesionNoValidaException.class);
        verify(sesiones, times(3)).revocarCadena(anyLong(), anyString(), any(), anyString());
        verify(bitacora).registrar(eq(TipoEvento.REUSO_TOKEN), eq(9L), eq("metro\\unitaria"), eq(100L), any(),
                eq("SESIONES_REVOCADAS=2"), eq(AHORA), eq("msedj-login"));
    }

    @Test
    void laRevocacionDeLaCadenaTieneUnLimiteDePasadas() {
        sesionReusada();
        when(sesiones.revocarCadena(anyLong(), anyString(), any(), anyString())).thenReturn(1);
        assertThatThrownBy(() -> servicio.renovar("r", new ContextoSolicitud(null, null)))
                .isInstanceOf(SesionNoValidaException.class);
        verify(sesiones, times(SesionServiceImpl.PASADAS_MAXIMAS_REVOCACION)).revocarCadena(anyLong(), anyString(), any(), anyString());
    }
}
