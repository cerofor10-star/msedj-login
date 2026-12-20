package mx.gob.imss.edj.login.exception;

import mx.gob.imss.edj.login.helpers.HelpersResponseService;
import mx.gob.imss.edj.login.helpers.MensajesRespuesta;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@ExtendWith(OutputCaptureExtension.class)
class GlobalExceptionHandlerHttpTest {
    private static final String DATO_SENSIBLE = "CURP-SINTETICA-XAXX010101";

    private MockMvc mockMvc;

    @BeforeEach
    void configurar() {
        mockMvc = MockMvcBuilders.standaloneSetup(new ControladorAccesorio())
                .setControllerAdvice(new GlobalExceptionHandler(new HelpersResponseService()))
                .build();
    }

    @Test
    void errorInesperadoEs500GenericoSinDatosNiTraza(CapturedOutput salida) throws Exception {
        String cuerpo = esperarSobre(mockMvc.perform(get("/accesorio/falla-interna")), 500,
                MensajesRespuesta.ERROR_INTERNO).andReturn().getResponse().getContentAsString();
        assertThat(cuerpo).doesNotContain(DATO_SENSIBLE).doesNotContain("Exception").doesNotContain("\tat ");
        assertThat(salida.getAll()).contains("Error interno no controlado").contains(IllegalStateException.class.getName())
                .doesNotContain(DATO_SENSIBLE);
    }

    @Test
    void reglaDeNegocioSigueSiendo422() throws Exception {
        esperarSobre(mockMvc.perform(get("/accesorio/regla")), 422, MensajesRespuesta.OPERACION_NO_COMPLETADA);
    }

    @Test
    void jsonMalformadoEs400() throws Exception {
        esperarSobre(mockMvc.perform(post("/accesorio/json").contentType(MediaType.APPLICATION_JSON).content("{\"valor\":")),
                400, MensajesRespuesta.SOLICITUD_INVALIDA);
    }

    @Test
    void validacionDeEntradaEs400SinEcoDelValor() throws Exception {
        String cuerpo = esperarSobre(mockMvc.perform(post("/accesorio/json").contentType(MediaType.APPLICATION_JSON)
                .content("{\"valor\":\" \"}")), 400, MensajesRespuesta.SOLICITUD_INVALIDA)
                .andReturn().getResponse().getContentAsString();
        assertThat(cuerpo).doesNotContain("NotBlank").doesNotContain("valor");
    }

    @Test
    void parametroDeTipoIncorrectoEs400() throws Exception {
        esperarSobre(mockMvc.perform(get("/accesorio/numero").param("n", DATO_SENSIBLE)), 400, MensajesRespuesta.SOLICITUD_INVALIDA);
    }

    @Test
    void rutaInexistenteEs404() throws Exception {
        esperarSobre(mockMvc.perform(get("/accesorio/no-existe")), 404, MensajesRespuesta.RECURSO_NO_ENCONTRADO);
    }

    @Test
    void responseStatusExceptionConservaSuCodigo() throws Exception {
        esperarSobre(mockMvc.perform(get("/accesorio/no-encontrado")), 404, MensajesRespuesta.RECURSO_NO_ENCONTRADO);
    }

    @Test
    void metodoNoPermitidoEs405ConCabeceraAllow() throws Exception {
        esperarSobre(mockMvc.perform(get("/accesorio/json")), 405, MensajesRespuesta.METODO_NO_PERMITIDO)
                .andExpect(header().exists("Allow"));
    }

    @Test
    void acceptNoSoportadoEs406SinCuerpo() throws Exception {
        mockMvc.perform(get("/accesorio/ok").accept(MediaType.APPLICATION_XML))
                .andExpect(status().isNotAcceptable())
                .andExpect(content().string(""));
    }

    @Test
    void cargaExcedidaEs413() throws Exception {
        esperarSobre(mockMvc.perform(get("/accesorio/carga-excedida")), 413, MensajesRespuesta.CONTENIDO_DEMASIADO_GRANDE);
    }

    @Test
    void tipoDeContenidoNoSoportadoEs415() throws Exception {
        esperarSobre(mockMvc.perform(post("/accesorio/json").contentType(MediaType.TEXT_PLAIN).content("x")),
                415, MensajesRespuesta.TIPO_CONTENIDO_NO_SOPORTADO);
    }

    @Test
    void excepcionConResponseStatusNoSeConvierteEn500() throws Exception {
        esperarSobre(mockMvc.perform(get("/accesorio/conflicto")), 409, MensajesRespuesta.CONFLICTO);
    }

    private ResultActions esperarSobre(ResultActions accion, int codigo, String mensaje) throws Exception {
        return accion.andExpect(status().is(codigo))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.code").value(codigo))
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.data").doesNotExist())
                .andExpect(jsonPath("$.businessMessage").value(mensaje));
    }

    record Entrada(@NotBlank String valor) {
    }

    @ResponseStatus(HttpStatus.CONFLICT)
    static class ConflictoAccesorioException extends RuntimeException {
        ConflictoAccesorioException() {
            super(DATO_SENSIBLE);
        }
    }

    /** Accesorio de prueba: dispara excepciones reales del framework; no es un endpoint del servicio. */
    @RestController
    @RequestMapping("/accesorio")
    static class ControladorAccesorio {
        @GetMapping(value = "/ok", produces = MediaType.APPLICATION_JSON_VALUE)
        Map<String, String> ok() {
            return Map.of("estado", "ok");
        }

        @PostMapping(value = "/json", consumes = MediaType.APPLICATION_JSON_VALUE)
        Map<String, String> json(@Valid @RequestBody Entrada entrada) {
            return Map.of("valor", entrada.valor());
        }

        @GetMapping("/numero")
        Map<String, Integer> numero(@RequestParam int n) {
            return Map.of("n", n);
        }

        @GetMapping("/falla-interna")
        Map<String, String> fallaInterna() {
            throw new IllegalStateException(DATO_SENSIBLE, new IllegalArgumentException(DATO_SENSIBLE));
        }

        @GetMapping("/regla")
        Map<String, String> regla() {
            throw new ReglaNegocioException(DATO_SENSIBLE);
        }

        @GetMapping("/no-encontrado")
        Map<String, String> noEncontrado() {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, DATO_SENSIBLE);
        }

        @GetMapping("/carga-excedida")
        Map<String, String> cargaExcedida() {
            throw new MaxUploadSizeExceededException(1024);
        }

        @GetMapping("/conflicto")
        Map<String, String> conflicto() {
            throw new ConflictoAccesorioException();
        }
    }
}
