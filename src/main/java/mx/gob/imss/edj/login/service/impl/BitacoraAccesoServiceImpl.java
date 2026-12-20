package mx.gob.imss.edj.login.service.impl;

import mx.gob.imss.edj.login.entity.EventoAcceso;
import mx.gob.imss.edj.login.enums.TipoEvento;
import mx.gob.imss.edj.login.repository.EventoAccesoRepository;
import mx.gob.imss.edj.login.service.BitacoraAccesoService;
import mx.gob.imss.edj.login.service.ContextoSolicitud;
import mx.gob.imss.edj.login.util.Textos;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

@Service
public class BitacoraAccesoServiceImpl implements BitacoraAccesoService {

    static final int LONGITUD_CUENTA = 100;
    static final int LONGITUD_DETALLE = 500;

    private final EventoAccesoRepository eventos;

    public BitacoraAccesoServiceImpl(EventoAccesoRepository eventos) {
        this.eventos = eventos;
    }

    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    public void registrar(TipoEvento tipo, Long idUsuario, String cuenta, Long idSesion, ContextoSolicitud contexto,
                          String detalle, Instant instante, String actor) {
        eventos.save(EventoAcceso.nuevo(tipo, idUsuario, Textos.truncar(cuenta, LONGITUD_CUENTA), idSesion,
                contexto.ip(), contexto.agenteUsuario(), Textos.truncar(detalle, LONGITUD_DETALLE), instante,
                Textos.truncar(actor, LONGITUD_CUENTA)));
    }
}
