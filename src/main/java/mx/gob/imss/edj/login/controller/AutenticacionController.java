package mx.gob.imss.edj.login.controller;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import mx.gob.imss.edj.login.config.OpenApiConfig;
import mx.gob.imss.edj.login.dto.request.SolicitudLogin;
import mx.gob.imss.edj.login.dto.request.SolicitudLogout;
import mx.gob.imss.edj.login.dto.request.SolicitudRefresh;
import mx.gob.imss.edj.login.dto.request.SolicitudValidar;
import mx.gob.imss.edj.login.dto.response.RespuestaToken;
import mx.gob.imss.edj.login.dto.response.RespuestaValidacion;
import mx.gob.imss.edj.login.dto.response.ResponseServiceDto;
import mx.gob.imss.edj.login.exception.SesionNoValidaException;
import mx.gob.imss.edj.login.security.ExtractorBearer;
import mx.gob.imss.edj.login.service.AutenticacionService;
import mx.gob.imss.edj.login.service.ContextoSolicitud;
import mx.gob.imss.edj.login.service.SesionService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Endpoints de autenticacion. Contrato aprobado: exitos planos (sin sobre); errores 400/401/500 con
 * ResponseServiceDto, salvo /validar 401 que responde exactamente {"valido": false}; logout 204 sin cuerpo.
 */
@RestController
@RequestMapping(path = "/api/v1/auth", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "Autenticacion", description = "Login, renovacion, validacion y cierre de sesion con JWT")
public class AutenticacionController {

    private final AutenticacionService autenticacion;
    private final SesionService sesiones;

    public AutenticacionController(AutenticacionService autenticacion, SesionService sesiones) {
        this.autenticacion = autenticacion;
        this.sesiones = sesiones;
    }

    @PostMapping(path = "/login", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Inicia sesion con matricula, dominio\\cuenta o cuenta y contrasena")
    @ApiResponse(responseCode = "200", description = "Tokens emitidos (expiraEn y refreshExpiraEn en segundos)")
    @ApiResponse(responseCode = "400", description = "Entrada vacia o demasiado larga",
            content = @Content(schema = @Schema(implementation = ResponseServiceDto.class)))
    @ApiResponse(responseCode = "401", description = "Usuario o contrasena incorrectos (cualquier causa)",
            content = @Content(schema = @Schema(implementation = ResponseServiceDto.class)))
    public ResponseEntity<RespuestaToken> login(@Valid @RequestBody SolicitudLogin solicitud, HttpServletRequest peticion) {
        return ResponseEntity.ok(autenticacion.login(solicitud, contexto(peticion)));
    }

    @PostMapping(path = "/refresh", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Rota el refresh token y emite un token de acceso nuevo")
    @ApiResponse(responseCode = "200", description = "Tokens nuevos con los segundos reales restantes")
    @ApiResponse(responseCode = "401", description = "Sesion no valida",
            content = @Content(schema = @Schema(implementation = ResponseServiceDto.class)))
    public ResponseEntity<RespuestaToken> refresh(@Valid @RequestBody SolicitudRefresh solicitud,
                                                  HttpServletRequest peticion) {
        return ResponseEntity.ok(sesiones.renovar(solicitud.refreshToken(), contexto(peticion)));
    }

    @PostMapping(path = "/validar", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Valida un token de acceso (uso entre microservicios)")
    @ApiResponse(responseCode = "200", description = "Token valido con los datos del usuario")
    @ApiResponse(responseCode = "401", description = "Exactamente {\"valido\": false}, sin detalles")
    public ResponseEntity<RespuestaValidacion> validar(@Valid @RequestBody SolicitudValidar solicitud) {
        return sesiones.validar(solicitud.token())
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(RespuestaValidacion.noValido()));
    }

    @GetMapping("/me")
    @Operation(summary = "Datos de la sesion del token Bearer (uso del frontend)",
            security = @SecurityRequirement(name = OpenApiConfig.ESQUEMA_BEARER))
    @ApiResponse(responseCode = "200", description = "Mismos datos que validar")
    @ApiResponse(responseCode = "401", description = "Sesion no valida",
            content = @Content(schema = @Schema(implementation = ResponseServiceDto.class)))
    public ResponseEntity<RespuestaValidacion> me(
            @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String autorizacion) {
        return ExtractorBearer.extraer(autorizacion)
                .flatMap(sesiones::validar)
                .map(ResponseEntity::ok)
                .orElseThrow(SesionNoValidaException::new);
    }

    @PostMapping("/logout")
    @Operation(summary = "Cierra la sesion del token Bearer (idempotente). Exige token con firma, emisor y vigencia validos",
            security = @SecurityRequirement(name = OpenApiConfig.ESQUEMA_BEARER))
    @ApiResponse(responseCode = "204", description = "Sesion cerrada o ya cerrada")
    @ApiResponse(responseCode = "401", description = "Sesion no valida",
            content = @Content(schema = @Schema(implementation = ResponseServiceDto.class)))
    public ResponseEntity<Void> logout(
            @RequestHeader(name = HttpHeaders.AUTHORIZATION, required = false) String autorizacion,
            @Valid @RequestBody(required = false) SolicitudLogout solicitud, HttpServletRequest peticion) {
        String token = ExtractorBearer.extraer(autorizacion).orElseThrow(SesionNoValidaException::new);
        String refreshToken = solicitud == null ? null : solicitud.refreshToken();
        sesiones.cerrar(token, refreshToken, contexto(peticion));
        return ResponseEntity.noContent().build();
    }

    private static ContextoSolicitud contexto(HttpServletRequest peticion) {
        return ContextoSolicitud.de(peticion.getRemoteAddr(), peticion.getHeader(HttpHeaders.USER_AGENT));
    }
}
