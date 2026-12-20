package mx.gob.imss.edj.login.dto.response;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/** Contrato institucional; el nombre de cada propiedad se publica en camelCase. */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class ResponseServiceDto {
    private String businessMessage;
    private Object data;
    private boolean success;
    private int code;
}
