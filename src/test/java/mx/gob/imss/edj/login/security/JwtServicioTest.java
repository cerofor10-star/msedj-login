package mx.gob.imss.edj.login.security;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import mx.gob.imss.edj.login.config.EdjPropiedades;
import mx.gob.imss.edj.login.soporte.Entidades;
import mx.gob.imss.edj.login.soporte.RelojPruebas;
import mx.gob.imss.edj.login.util.Reloj;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class JwtServicioTest {

    private static final Instant INICIO = Instant.parse("2031-03-01T18:00:00Z");
    private final byte[] clave = new byte[64];
    private final RelojPruebas reloj = new RelojPruebas(INICIO);
    private final JwtServicio jwt;

    JwtServicioTest() {
        for (int i = 0; i < clave.length; i++) {
            clave[i] = (byte) (i * 7 + 3);
        }
        jwt = servicio(clave, "msedj-login");
    }

    private JwtServicio servicio(byte[] bytes, String emisor) {
        EdjPropiedades propiedades = new EdjPropiedades(
                new EdjPropiedades.Jwt(Base64.getEncoder().encodeToString(bytes), emisor, 30),
                new EdjPropiedades.Refresh(32), new EdjPropiedades.Sesion(12),
                new EdjPropiedades.Autenticacion("base-datos", "metro", 120_000, 5, 15),
                new EdjPropiedades.Http(16384), null);
        return new JwtServicio(propiedades, new Reloj(reloj));
    }

    private String emitir(Duration vigencia) {
        return jwt.emitir(Entidades.usuario(41, "PERSONAL", true, "{bcrypt}secreto"), List.of("ADMIN", "CENTRAL"),
                true, 77L, INICIO, INICIO.plus(vigencia));
    }

    @Test
    void emiteYVerificaConTodosLosClaims() {
        String token = emitir(Duration.ofMinutes(30));
        DatosTokenAcceso datos = jwt.verificar(token).orElseThrow();
        assertThat(datos.idUsuario()).isEqualTo(41L);
        assertThat(datos.idSesion()).isEqualTo(77L);
        assertThat(datos.cuenta()).isEqualTo("metro\\unitaria");
        assertThat(datos.nombre()).isEqualTo("Usuario Unitario");
        assertThat(datos.idOoad()).isEqualTo(7L);
        assertThat(datos.roles()).containsExactly("ADMIN", "CENTRAL");
        assertThat(datos.ambitoNacional()).isTrue();
        assertThat(datos.expira()).isEqualTo(INICIO.plus(Duration.ofMinutes(30)));
        String encabezado = new String(Base64.getUrlDecoder().decode(token.split("\\.")[0]));
        assertThat(encabezado).contains("\"alg\":\"HS256\"");
        String payload = new String(Base64.getUrlDecoder().decode(token.split("\\.")[1]));
        assertThat(payload).doesNotContain("bcrypt", "secreto", "matricula");
    }

    @Test
    void vigenciaSinTolerancia() {
        String token = emitir(Duration.ofMinutes(30));
        reloj.avanzar(Duration.ofMinutes(30).minusSeconds(1));
        assertThat(jwt.verificar(token)).isPresent();
        reloj.avanzar(Duration.ofSeconds(1));
        assertThat(jwt.verificar(token)).isEmpty();
    }

    @Test
    void firmaAlteradaOtroEmisorYOtraClaveSeRechazan() {
        String token = emitir(Duration.ofMinutes(30));
        String alterado = token.substring(0, token.length() - 3) + (token.endsWith("AAA") ? "BBB" : "AAA");
        assertThat(jwt.verificar(alterado)).isEmpty();
        assertThat(servicio(clave, "otro-emisor").verificar(token)).isEmpty();
        byte[] otra = clave.clone();
        otra[0]++;
        assertThat(servicio(otra, "msedj-login").verificar(token)).isEmpty();
        assertThat(jwt.verificar("basura")).isEmpty();
        assertThat(jwt.verificar("")).isEmpty();
    }

    @Test
    void soloSeAceptaHs256YClaimsCompletos() {
        String hs512 = Jwts.builder().issuer("msedj-login").subject("41").expiration(Date.from(INICIO.plusSeconds(600)))
                .claim("sid", 77L).claim("cuenta", "c").claim("nombre", "n").claim("idOoad", 1L)
                .claim("roles", List.of()).claim("ambitoNacional", false)
                .signWith(Keys.hmacShaKeyFor(clave), Jwts.SIG.HS512).compact();
        assertThat(jwt.verificar(hs512)).isEmpty();
        String sinSid = Jwts.builder().issuer("msedj-login").subject("41").expiration(Date.from(INICIO.plusSeconds(600)))
                .claim("cuenta", "c").claim("nombre", "n").claim("idOoad", 1L)
                .claim("roles", List.of()).claim("ambitoNacional", false)
                .signWith(Keys.hmacShaKeyFor(clave), Jwts.SIG.HS256).compact();
        assertThat(jwt.verificar(sinSid)).isEmpty();
        String subNoNumerico = Jwts.builder().issuer("msedj-login").subject("abc").expiration(Date.from(INICIO.plusSeconds(600)))
                .claim("sid", 77L).claim("cuenta", "c").claim("nombre", "n").claim("idOoad", 1L)
                .claim("roles", List.of()).claim("ambitoNacional", false)
                .signWith(Keys.hmacShaKeyFor(clave), Jwts.SIG.HS256).compact();
        assertThat(jwt.verificar(subNoNumerico)).isEmpty();
        String sinFirma = Jwts.builder().issuer("msedj-login").subject("41").expiration(Date.from(INICIO.plusSeconds(600)))
                .compact();
        assertThat(jwt.verificar(sinFirma)).isEmpty();
    }

    private String refresh(Duration vigencia) {
        return jwt.emitirRefresh(41L, "a".repeat(43), INICIO, INICIO.plus(vigencia));
    }

    @Test
    void refreshTokenEsJwtHs256CompletoConTipoRefresh() {
        String token = refresh(Duration.ofMinutes(32));
        assertThat(token.split("\\.")).hasSize(3);
        String encabezado = new String(Base64.getUrlDecoder().decode(token.split("\\.")[0]));
        assertThat(encabezado).contains("\"alg\":\"HS256\"");
        String payload = new String(Base64.getUrlDecoder().decode(token.split("\\.")[1]));
        assertThat(payload).contains("\"iss\":\"msedj-login\"", "\"sub\":\"41\"", "\"iat\"", "\"exp\"",
                "\"jti\":\"" + "a".repeat(43) + "\"", "\"tipo\":\"refresh\"").doesNotContain("\"sid\"", "\"roles\"");
        assertThat(jwt.verificarRefresh(token)).contains(41L);
    }

    @Test
    void refreshVencidoConservaLaFirmaVerificadaParaQueLaSesionDecida() {
        String token = refresh(Duration.ofMinutes(32));
        reloj.avanzar(Duration.ofHours(1));
        assertThat(jwt.verificarRefresh(token)).contains(41L);
        assertThat(servicio(clave, "otro-emisor").verificarRefresh(token)).isEmpty();
    }

    @Test
    void refreshYAccesoNoSonIntercambiables() {
        assertThat(jwt.verificar(refresh(Duration.ofMinutes(32)))).isEmpty();
        assertThat(jwt.verificarRefresh(emitir(Duration.ofMinutes(30)))).isEmpty();
        String payload = new String(Base64.getUrlDecoder().decode(emitir(Duration.ofMinutes(30)).split("\\.")[1]));
        assertThat(payload).contains("\"tipo\":\"acceso\"");
    }

    @Test
    void refreshAlteradoDeOtroEmisorOtraClaveOtroAlgoritmoOIncompletoSeRechaza() {
        String token = refresh(Duration.ofMinutes(32));
        String alterado = token.substring(0, token.length() - 3) + (token.endsWith("AAA") ? "BBB" : "AAA");
        assertThat(jwt.verificarRefresh(alterado)).isEmpty();
        assertThat(servicio(clave, "otro-emisor").verificarRefresh(token)).isEmpty();
        byte[] otra = clave.clone();
        otra[0]++;
        assertThat(servicio(otra, "msedj-login").verificarRefresh(token)).isEmpty();
        assertThat(jwt.verificarRefresh("basura")).isEmpty();
        assertThat(jwt.verificarRefresh("")).isEmpty();
        Date expira = Date.from(INICIO.plusSeconds(600));
        String hs512 = Jwts.builder().issuer("msedj-login").subject("41").id("j").expiration(expira)
                .claim("tipo", "refresh").signWith(Keys.hmacShaKeyFor(clave), Jwts.SIG.HS512).compact();
        assertThat(jwt.verificarRefresh(hs512)).isEmpty();
        String sinJti = Jwts.builder().issuer("msedj-login").subject("41").expiration(expira)
                .claim("tipo", "refresh").signWith(Keys.hmacShaKeyFor(clave), Jwts.SIG.HS256).compact();
        assertThat(jwt.verificarRefresh(sinJti)).isEmpty();
        String sinSub = Jwts.builder().issuer("msedj-login").id("j").expiration(expira)
                .claim("tipo", "refresh").signWith(Keys.hmacShaKeyFor(clave), Jwts.SIG.HS256).compact();
        assertThat(jwt.verificarRefresh(sinSub)).isEmpty();
        String subNoNumerico = Jwts.builder().issuer("msedj-login").subject("abc").id("j").expiration(expira)
                .claim("tipo", "refresh").signWith(Keys.hmacShaKeyFor(clave), Jwts.SIG.HS256).compact();
        assertThat(jwt.verificarRefresh(subNoNumerico)).isEmpty();
        String sinTipo = Jwts.builder().issuer("msedj-login").subject("41").id("j").expiration(expira)
                .signWith(Keys.hmacShaKeyFor(clave), Jwts.SIG.HS256).compact();
        assertThat(jwt.verificarRefresh(sinTipo)).isEmpty();
    }
}
