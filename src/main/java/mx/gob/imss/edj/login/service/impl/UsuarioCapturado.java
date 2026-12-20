package mx.gob.imss.edj.login.service.impl;

/** Usuario capturado en el login: candidato a matricula (solo trim) y dominio\cuenta normalizados. */
record UsuarioCapturado(String matricula, String dominio, String cuenta) {

    String cuentaCompleta() {
        return dominio + "\\" + cuenta;
    }
}
