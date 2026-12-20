package mx.gob.imss.edj.login.helpers;

import mx.gob.imss.edj.login.dto.response.ResponseServiceDto;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class HelpersResponseServiceTest {
    /** Ejemplo de mensaje del catalogo funcional aprobado de un sistema (no pertenece a MensajesRespuesta). */
    private static final String MENSAJE_FUNCIONAL_APROBADO = "La solicitud de registro fue recibida correctamente.";
    private final HelpersResponseService helpers = new HelpersResponseService();

    @Test
    void buildExitoConservaMensajeYDatosConCodigo200() {
        var datos = List.of("elemento");
        ResponseServiceDto r = helpers.buildExito(MensajesRespuesta.OPERACION_NO_COMPLETADA, datos);
        assertEquals(MensajesRespuesta.OPERACION_NO_COMPLETADA, r.getBusinessMessage());
        assertSame(datos, r.getData());
        assertTrue(r.isSuccess());
        assertEquals(HttpStatus.OK.value(), r.getCode());
    }

    @Test
    void buildErrorPredeterminadoEs500SinDatos() {
        ResponseServiceDto r = helpers.buildError(MensajesRespuesta.ERROR_INTERNO);
        assertEquals(MensajesRespuesta.ERROR_INTERNO, r.getBusinessMessage());
        assertNull(r.getData());
        assertFalse(r.isSuccess());
        assertEquals(500, r.getCode());
    }

    @ParameterizedTest
    @ValueSource(ints = {400, 401, 403, 404, 405, 409, 413, 415, 422, 500, 503})
    void buildErrorConEstadoExplicitoUsaElMismoCodigoHttp(int codigo) {
        ResponseServiceDto r = helpers.buildError(MensajesRespuesta.paraEstado(codigo), HttpStatusCode.valueOf(codigo));
        assertEquals(codigo, r.getCode());
        assertFalse(r.isSuccess());
        assertNull(r.getData());
        assertEquals(MensajesRespuesta.paraEstado(codigo), r.getBusinessMessage());
    }

    @ParameterizedTest
    @ValueSource(ints = {100, 200, 201, 204, 301, 302, 304})
    void buildErrorRechazaCodigosQueNoSonDeError(int codigo) {
        assertThrows(IllegalArgumentException.class,
                () -> helpers.buildError(MensajesRespuesta.ERROR_INTERNO, HttpStatusCode.valueOf(codigo)));
    }

    @Test
    void buildErrorRechazaEstadoNulo() {
        assertThrows(IllegalArgumentException.class, () -> helpers.buildError(MensajesRespuesta.ERROR_INTERNO, null));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void rechazaMensajesNulosOVacios(String mensaje) {
        assertThrows(IllegalArgumentException.class, () -> helpers.buildExito(mensaje, null));
        assertThrows(IllegalArgumentException.class, () -> helpers.buildError(mensaje));
        assertThrows(IllegalArgumentException.class, () -> helpers.buildError(mensaje, HttpStatus.BAD_REQUEST));
    }

    @Test
    void coherenciaEntreSuccessCodeYDatos() {
        ResponseServiceDto exito = helpers.buildExito(MensajesRespuesta.OPERACION_NO_COMPLETADA, null);
        assertTrue(exito.isSuccess());
        assertTrue(HttpStatusCode.valueOf(exito.getCode()).is2xxSuccessful());
        ResponseServiceDto error = helpers.buildError(MensajesRespuesta.SOLICITUD_INVALIDA, HttpStatus.BAD_REQUEST);
        assertFalse(error.isSuccess());
        assertTrue(HttpStatusCode.valueOf(error.getCode()).isError());
        assertNull(error.getData());
    }

    @ParameterizedTest
    @ValueSource(ints = {400, 401, 403, 404, 405, 409, 413, 415, 418, 422, 500, 502, 503})
    void mensajesPorEstadoSonFijosYNoVacios(int codigo) {
        String mensaje = MensajesRespuesta.paraEstado(codigo);
        assertNotNull(mensaje);
        assertFalse(mensaje.isBlank());
        assertSame(mensaje, MensajesRespuesta.paraEstado(codigo));
    }

    @Test
    void cualquier5xxUsaMensajeGenericoInterno() {
        assertEquals(MensajesRespuesta.ERROR_INTERNO, MensajesRespuesta.paraEstado(500));
        assertEquals(MensajesRespuesta.ERROR_INTERNO, MensajesRespuesta.paraEstado(503));
    }

    @Test
    void catalogoTecnicoEsAceptadoPorElHelper() {
        for (int codigo : new int[] {400, 401, 403, 404, 405, 409, 413, 415, 418, 422, 500}) {
            String mensaje = MensajesRespuesta.paraEstado(codigo);
            assertEquals(mensaje, helpers.buildError(mensaje, HttpStatusCode.valueOf(codigo)).getBusinessMessage());
        }
    }

    /** El helper no impone un catalogo universal: los mensajes funcionales aprobados de cada sistema se aceptan. */
    @ParameterizedTest
    @ValueSource(strings = {MENSAJE_FUNCIONAL_APROBADO, "No existe información para el periodo consultado.",
            "El trámite se registró correctamente con el folio indicado en la respuesta."})
    void aceptaMensajesFuncionalesAutorizadosNoCatalogados(String mensajeAutorizado) {
        assertEquals(mensajeAutorizado, helpers.buildExito(mensajeAutorizado, null).getBusinessMessage());
        assertEquals(mensajeAutorizado, helpers.buildError(mensajeAutorizado, HttpStatus.NOT_FOUND).getBusinessMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = {"java.lang.IllegalStateException: CURP-SINTETICA", "NullPointerException",
            "Caused by: dato interno", "at mx.gob.imss.Clase.metodo(Clase.java:42)",
            "ERROR: duplicate key value SQLSTATE 23505", "ORA-00001: restricción única violada"})
    void rechazaTextoTecnicoDeExcepciones(String textoTecnico) {
        assertThrows(IllegalArgumentException.class, () -> helpers.buildExito(textoTecnico, null));
        assertThrows(IllegalArgumentException.class, () -> helpers.buildError(textoTecnico));
        assertThrows(IllegalArgumentException.class, () -> helpers.buildError(textoTecnico, HttpStatus.BAD_REQUEST));
    }

    @Test
    void rechazaRepresentacionDeUnaExcepcionSinRevelarSuContenido() {
        var excepcion = new IllegalArgumentException("CURP-SINTETICA");
        var rechazo = assertThrows(IllegalArgumentException.class, () -> helpers.buildError(excepcion.toString()));
        assertFalse(rechazo.getMessage().contains("CURP-SINTETICA"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"Mensaje\nmultilínea", "Mensaje\rcon retorno", "Mensaje\tcon tabulador", "Mensaje\0nulo"})
    void rechazaCaracteresDeControl(String mensaje) {
        assertThrows(IllegalArgumentException.class, () -> helpers.buildExito(mensaje, null));
        assertThrows(IllegalArgumentException.class, () -> helpers.buildError(mensaje));
    }

    @Test
    void respetaLongitudMaximaDelMensaje() {
        String limite = "a".repeat(HelpersResponseService.LONGITUD_MAXIMA_MENSAJE);
        assertEquals(limite, helpers.buildExito(limite, null).getBusinessMessage());
        assertThrows(IllegalArgumentException.class, () -> helpers.buildError(limite + "a"));
    }
}
