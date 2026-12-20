package mx.gob.imss.edj.login.util;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.regex.Pattern;

/**
 * Normaliza la direccion remota para la columna inet. Solo acepta literales IPv4/IPv6 (nunca resuelve nombres
 * por DNS); cualquier otro valor se guarda como null para no provocar un error de conversion en la base.
 */
public final class DireccionIp {

    private static final Pattern IPV4 = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");
    private static final Pattern IPV6 = Pattern.compile("^(?=.*:)[0-9A-Fa-f:][0-9A-Fa-f:.]*$");
    private static final int LONGITUD_MAXIMA = 45;

    private DireccionIp() {
    }

    public static String normalizar(String remota) {
        if (remota == null || remota.length() > LONGITUD_MAXIMA) {
            return null;
        }
        if (IPV4.matcher(remota).matches()) {
            return remota;
        }
        if (!IPV6.matcher(remota).matches()) {
            return null;
        }
        try {
            // Empieza con hex o ':' y contiene ':': Java lo trata como literal IPv6 (lo acepta o lo rechaza) sin consultar DNS.
            return InetAddress.getByName(remota).getHostAddress();
        } catch (UnknownHostException ex) {
            return null;
        }
    }
}
