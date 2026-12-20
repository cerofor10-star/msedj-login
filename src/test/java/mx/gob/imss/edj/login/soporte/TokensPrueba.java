package mx.gob.imss.edj.login.soporte;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;

/** Tokens fabricados en pruebas con el secreto aleatorio de la ejecucion (o con otra clave). */
public final class TokensPrueba {

    private TokensPrueba() {
    }

    public static String firmar(byte[] clave, String emisor, long idUsuario, long idSesion, Instant emision, Instant expira) {
        return Jwts.builder().issuer(emisor).subject(String.valueOf(idUsuario))
                .issuedAt(Date.from(emision)).expiration(Date.from(expira)).id("prueba")
                .claim("sid", idSesion).claim("cuenta", "metro\\prueba").claim("nombre", "Prueba")
                .claim("idOoad", 1L).claim("roles", List.of("OPERATIVO")).claim("ambitoNacional", false)
                .signWith(Keys.hmacShaKeyFor(clave), Jwts.SIG.HS256).compact();
    }

    public static String firmar(String emisor, long idUsuario, long idSesion, Instant emision, Instant expira) {
        return firmar(Base64.getDecoder().decode(IntegracionBase.SECRETO_JWT), emisor, idUsuario, idSesion, emision, expira);
    }

    /** Cambia un caracter de la firma. */
    public static String alterarFirma(String token) {
        char ultimo = token.charAt(token.length() - 2);
        return token.substring(0, token.length() - 2) + (ultimo == 'A' ? 'B' : 'A') + token.charAt(token.length() - 1);
    }
}
