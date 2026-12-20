package mx.gob.imss.edj.login.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Header;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.security.Keys;
import mx.gob.imss.edj.login.config.EdjPropiedades;
import mx.gob.imss.edj.login.entity.Usuario;
import mx.gob.imss.edj.login.util.Reloj;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Emite y verifica los JWT HS256 del servicio: tokens de acceso ({@code tipo=acceso}) y refresh tokens
 * ({@code tipo=refresh}). Los claims no llevan contrasena, hash, matricula ni otros datos sensibles. La
 * verificacion exige firma valida con la clave del servicio, algoritmo HS256, emisor configurado y el tipo
 * esperado: un refresh token nunca se acepta como token de acceso ni al reves.
 */
@Component
public class JwtServicio {

    public static final String CLAIM_SESION = "sid";
    public static final String CLAIM_CUENTA = "cuenta";
    public static final String CLAIM_NOMBRE = "nombre";
    public static final String CLAIM_OOAD = "idOoad";
    public static final String CLAIM_ROLES = "roles";
    public static final String CLAIM_AMBITO = "ambitoNacional";
    public static final String CLAIM_TIPO = "tipo";
    public static final String TIPO_ACCESO = "acceso";
    public static final String TIPO_REFRESH = "refresh";
    static final String ALGORITMO = "HS256";

    private static final Logger LOG = LoggerFactory.getLogger(JwtServicio.class);

    private final SecretKey clave;
    private final String emisor;
    private final Reloj reloj;

    public JwtServicio(EdjPropiedades propiedades, Reloj reloj) {
        this.clave = Keys.hmacShaKeyFor(propiedades.jwt().claveHmac());
        this.emisor = propiedades.jwt().emisor();
        this.reloj = reloj;
    }

    public String emitir(Usuario usuario, List<String> roles, boolean ambitoNacional, Long idSesion,
                         Instant emision, Instant expiracion) {
        return Jwts.builder()
                .issuer(emisor)
                .subject(String.valueOf(usuario.getId()))
                .issuedAt(Date.from(emision))
                .expiration(Date.from(expiracion))
                .id(UUID.randomUUID().toString())
                .claim(CLAIM_TIPO, TIPO_ACCESO)
                .claim(CLAIM_SESION, idSesion)
                .claim(CLAIM_CUENTA, usuario.cuentaCompleta())
                .claim(CLAIM_NOMBRE, usuario.getNombre())
                .claim(CLAIM_OOAD, usuario.getIdOoad())
                .claim(CLAIM_ROLES, List.copyOf(roles))
                .claim(CLAIM_AMBITO, ambitoNacional)
                .signWith(clave, Jwts.SIG.HS256)
                .compact();
    }

    /** Claims del token si es autentico, del emisor esperado y vigente; vacio en cualquier otro caso. */
    public Optional<DatosTokenAcceso> verificar(String token) {
        try {
            Jws<Claims> jws = Jwts.parser()
                    .verifyWith(clave)
                    .requireIssuer(emisor)
                    .clock(() -> Date.from(reloj.ahora()))
                    .build()
                    .parseSignedClaims(token);
            if (!ALGORITMO.equals(jws.getHeader().getAlgorithm())) {
                throw new MalformedJwtException("Algoritmo no admitido");
            }
            Claims claims = jws.getPayload();
            if (TIPO_REFRESH.equals(claims.get(CLAIM_TIPO, String.class))) {
                throw new MalformedJwtException("Un refresh token no es un token de acceso");
            }
            if (!reloj.ahora().isBefore(claims.getExpiration().toInstant())) {
                // RFC 7519 4.1.4: el instante actual debe ser ANTERIOR a exp (jjwt acepta la igualdad).
                throw new ExpiredJwtException(jws.getHeader(), claims, "Token vencido");
            }
            List<String> roles = requerido(claims.get(CLAIM_ROLES, List.class)).stream()
                    .map(String::valueOf).toList();
            return Optional.of(new DatosTokenAcceso(
                    Long.valueOf(requerido(claims.getSubject())),
                    requerido(claims.get(CLAIM_SESION, Long.class)),
                    requerido(claims.get(CLAIM_CUENTA, String.class)),
                    requerido(claims.get(CLAIM_NOMBRE, String.class)),
                    requerido(claims.get(CLAIM_OOAD, Long.class)),
                    roles,
                    requerido(claims.get(CLAIM_AMBITO, Boolean.class)),
                    claims.getExpiration().toInstant()));
        } catch (JwtException | IllegalArgumentException ex) {
            // Solo el tipo: el mensaje de la excepcion puede incluir fragmentos del token.
            LOG.debug("Token de acceso rechazado: {}", ex.getClass().getSimpleName());
            return Optional.empty();
        }
    }

    /**
     * Refresh token JWT HS256: emisor, sujeto (id de usuario), emision, expiracion, {@code jti} aleatorio de 256
     * bits y {@code tipo=refresh}. No lleva el id de sesion: la sesion se localiza por el SHA-256 del JWT completo.
     */
    public String emitirRefresh(Long idUsuario, String identificador, Instant emision, Instant expiracion) {
        return Jwts.builder()
                .issuer(emisor)
                .subject(String.valueOf(idUsuario))
                .issuedAt(Date.from(emision))
                .expiration(Date.from(expiracion))
                .id(identificador)
                .claim(CLAIM_TIPO, TIPO_REFRESH)
                .signWith(clave, Jwts.SIG.HS256)
                .compact();
    }

    /**
     * Id de usuario del refresh token si es autentico: firma valida con la clave del servicio, HS256, emisor
     * configurado, {@code tipo=refresh}, {@code jti} presente y sujeto numerico; vacio en cualquier otro caso.
     * La expiracion NO se exige aqui: la decide la sesion en la base para poder revocarla y registrar el evento
     * (VENCIDA o DURACION_MAXIMA). jjwt solo informa el vencimiento despues de verificar la firma.
     */
    public Optional<Long> verificarRefresh(String token) {
        try {
            Header encabezado;
            Claims claims;
            try {
                Jws<Claims> jws = Jwts.parser()
                        .verifyWith(clave)
                        .clock(() -> Date.from(reloj.ahora()))
                        .build()
                        .parseSignedClaims(token);
                encabezado = jws.getHeader();
                claims = jws.getPayload();
            } catch (ExpiredJwtException vencido) {
                encabezado = vencido.getHeader();
                claims = vencido.getClaims();
            }
            if (!ALGORITMO.equals(encabezado.getAlgorithm()) || !emisor.equals(claims.getIssuer())
                    || !TIPO_REFRESH.equals(claims.get(CLAIM_TIPO, String.class))) {
                throw new MalformedJwtException("Refresh token no admitido");
            }
            requerido(claims.getId());
            return Optional.of(Long.valueOf(requerido(claims.getSubject())));
        } catch (JwtException | IllegalArgumentException ex) {
            LOG.debug("Refresh token rechazado: {}", ex.getClass().getSimpleName());
            return Optional.empty();
        }
    }

    private static <T> T requerido(T valor) {
        if (valor == null) {
            throw new MalformedJwtException("Claim obligatorio ausente");
        }
        return valor;
    }
}
