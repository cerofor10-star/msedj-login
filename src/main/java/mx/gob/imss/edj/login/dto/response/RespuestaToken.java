package mx.gob.imss.edj.login.dto.response;

/** Respuesta plana (sin sobre) de login y refresh, segun el contrato aprobado. Vigencias en segundos. */
public record RespuestaToken(String tokenAcceso, String tipo, long expiraEn, String refreshToken, long refreshExpiraEn) {

    public static final String TIPO_BEARER = "Bearer";

    @Override
    public String toString() {
        return "RespuestaToken[tipo=" + tipo + ", expiraEn=" + expiraEn + ", refreshExpiraEn=" + refreshExpiraEn + "]";
    }
}
