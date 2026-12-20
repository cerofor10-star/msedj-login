# msedj-login

Autenticación del portal del Ecosistema Digital Jurídico (EDJ, IMSS): login, renovación, validación y cierre de sesión con JWT.

| Dato | Valor |
|---|---|
| groupId / artifactId | `mx.gob.imss.edj` / `msedj-login` |
| Paquete base | `mx.gob.imss.edj.login` |
| Java / Spring Boot | 21 / 4.1.3 (Spring Framework 7.0, Spring Security 7.1, Hibernate 7.4, Jackson 3) |
| OpenAPI | springdoc-openapi 3.2.0. Según la matriz oficial, Boot 4.1.x usa springdoc 3.1.x a 3.2.x; la 3.2.0 se compiló sobre Boot 4.1.2 |
| JWT | jjwt 0.13.0 (api/impl/jackson). `jjwt-jackson` usa Jackson 2 (gestionado por Boot), que convive con Jackson 3; no hizo falta Nimbus |
| Base de datos | PostgreSQL, esquema `edjbdds` (bd-v1.7), Spring Data JPA, `ddl-auto: validate`, sin Flyway |
| Contexto | raíz; endpoints en `/api/v1/auth/...` |

## Endpoints y contrato

Los éxitos son **planos**, sin sobre, como fija el contrato aprobado (regla 5 de `contrato-response-service.md`). Los errores 400, 401, 403, 404, 405, 413, 415 y 500 usan el sobre institucional `ResponseServiceDto` (`businessMessage` = mensaje genérico, `data` = null, `success` = false, `code` = estado HTTP). Hay dos excepciones: `/validar` responde 401 con exactamente `{"valido": false}`, y 204 y 406 van sin cuerpo.

| Método y ruta | Éxito | Fallo |
|---|---|---|
| `POST /api/v1/auth/login` `{usuario, contrasena}` | 200 `{tokenAcceso, tipo:"Bearer", expiraEn:1800, refreshToken, refreshExpiraEn:1920}` | 401 «Usuario o contraseña incorrectos» (cualquier causa); 400 entrada inválida |
| `POST /api/v1/auth/refresh` `{refreshToken}` | 200, mismo formato, con los segundos reales restantes | 401 «Sesión no válida» |
| `POST /api/v1/auth/validar` `{token}` | 200 `{valido:true, idUsuario, cuenta, nombre, idOoad, roles, ambitoNacional, expiraEl}` | 401 `{"valido": false}` |
| `GET /api/v1/auth/me` (Bearer) | 200, los mismos datos | 401 «Sesión no válida» |
| `POST /api/v1/auth/logout` (Bearer, cuerpo opcional `{refreshToken}`) | 204 (idempotente) | 401 «Sesión no válida» |
| `GET /actuator/health` | 200 `{"status":"UP"}` (sin detalles) | 503 |

Límites de entrada (400): `usuario` hasta 100 caracteres; `contrasena` hasta 128 caracteres; `refreshToken` hasta 1024; `token` hasta 4096; ningún campo vacío. El cuerpo completo admite 16384 bytes (`edj.http.max-cuerpo-bytes`); más es 413. `Accept` sigue RFC 9110: si el rango más específico que incluye JSON trae `q=0`, se responde 406 sin cuerpo.

- **`usuario`** acepta la matrícula exacta (solo se quitan los espacios al inicio y al final; no cambia mayúsculas), `dominio\cuenta` o la cuenta sola (dominio `metro`). Dominio y cuenta se pasan a minúsculas y sin espacios. Primero se busca por matrícula y después por dominio y cuenta.
- **`validar` y `me` no escriben en la base** (transacción de solo lectura; no actualizan `stp_ultimo_uso`). Comprueban firma HS256, emisor, vigencia, que la sesión `sid` exista, sea del mismo usuario y no esté revocada ni vencida, y que el usuario siga activo.
- **`logout` exige un token con firma, emisor y vigencia válidos.** Con un token vencido responde 401; la sesión vence sola a los 32 minutos. Revoca la sesión del `sid` con motivo `LOGOUT`. Si el `refreshToken` del cuerpo es de otra sesión, se ignora (se compara su hash en tiempo constante). Repetir el logout responde 204 sin escribir otra vez.
- Después de un refresh, el token de acceso anterior deja de validar, porque su sesión queda revocada por `ROTACION`. El frontend debe usar siempre el último par de tokens.

## Vigencias y cuándo renovar (frontend)

| Token | Vigencia | Nota |
|---|---|---|
| Acceso (JWT HS256) | 30 min | Claims: `iss`, `sub` (id_usuario), `iat`, `exp`, `jti`, `sid`, `cuenta`, `nombre`, `idOoad`, `roles`, `ambitoNacional`. Sin contraseña, hash ni matrícula |
| Refresh (JWT HS256 completo: `iss`, `sub`, `iat`, `exp`, `jti` aleatorio de 256 bits, `tipo:"refresh"`) | 32 min desde su emisión | Cada refresh entrega uno nuevo con 32 min completos. En la base solo se guarda el SHA-256 del JWT completo. No es intercambiable con el token de acceso (`tipo:"acceso"`) |
| Sesión | 12 h desde el login original | Las rotaciones no la extienden; ningún token vence después del tope (`expiraEn`/`refreshExpiraEn` se recortan) |

**Renueva antes del minuto 30**, por ejemplo hacia el minuto 25. El margen del refresh sobre el acceso es de solo 2 minutos: con más de 32 minutos sin renovar hay que volver a hacer login. **No envíes dos refresh a la vez con el mismo token.** El segundo se trata como reúso y revoca toda la sesión (ver más abajo); serializa la renovación, por ejemplo con una sola promesa compartida.

## Reglas implementadas

- **Una transacción por operación.** Login y refresh confirman la transacción también cuando responden 401 (`noRollbackFor`), para que los eventos y las revocaciones queden registrados.
- **Login:** el usuario debe existir, estar activo, ser `PERSONAL` y tener contraseña. Su fila se bloquea con `SELECT ... FOR UPDATE` para serializar los intentos. Cada fallo inserta `LOGIN_FALLIDO` con la causa en `des_detalle` (`NO_REGISTRADO`, `INACTIVO`, `TIPO_CUENTA`, `SIN_CONTRASENA`, `BLOQUEADO`, `CONTRASENA_INCORRECTA`) y la cuenta normalizada en `des_cuenta_intentada` (truncada a 100). Si la cuenta no existe, no puede entrar o está bloqueada, se compara igualmente contra un hash ficticio PBKDF2 calculado al arrancar, para que el tiempo de respuesta sea el mismo.
- **Bloqueo por intentos, sin columnas nuevas:** la cuenta queda bloqueada si tiene 5 o más `LOGIN_FALLIDO` posteriores a su último `LOGIN_OK` en los últimos 15 minutos (consulta de `reglas_backend.md` §15, índice `ix_evento_acceso_usuario_tipo`). Mientras dura no se compara contra la contraseña real y se registra `BLOQUEADO`. Termina sola al salir de la ventana; un login correcto reinicia la cuenta. Igual que la consulta de referencia, los intentos rechazados por bloqueo también cuentan.
- **Refresh**, en orden: (0) verificar el JWT del refresh: firma HS256 con la clave del servicio, emisor, `tipo:"refresh"`, `jti` y `sub`; la expiración del JWT no se exige aquí porque la decide la sesión en el paso 2. Si no es válido, 401 sin consultar la base ni registrar evento. (1) Buscar la sesión por el SHA-256 del JWT con `FOR UPDATE` y comprobar que su usuario sea el `sub` del token; si no existe, 401 sin evento y un WARN en el log sin el token. (2) Si llegó al tope de 12 h (origen = emisión de la primera sesión, recorriendo `id_sesion_anterior` con una CTE recursiva) o venció su refresh: revocar con motivo `DURACION_MAXIMA` o `VENCIDA`, registrar `REVOCACION` y responder 401. Si ya estaba revocada, se responde 401 sin escribir. (3) Reúso, es decir, una sesión ya revocada o ya rotada: revocar toda la cadena con motivo `REUSO` (solo las sesiones no revocadas, sin sobrescribir motivos; se repite si una rotación concurrente añade una sesión), registrar `REUSO_TOKEN` y responder 401. (4) Si el usuario ya no está activo, no es `PERSONAL` o no tiene contraseña: revocar con `USUARIO_INACTIVO`, registrar `REVOCACION` y responder 401. (5) Rotar: revocar la actual con `ROTACION` y `stp_ultimo_uso`, crear una sesión nueva enlazada con 32 minutos recortados al tope, emitir un JWT nuevo con los roles vigentes y registrar `REFRESH`.
- **N-03 y §14:** en `edjt_sesion` solo se actualizan, con `UPDATE` por columna, la revocación, `stp_ultimo_uso` y el control. `edjt_usuario` es `@Immutable` y `cve_password` es `insertable=false, updatable=false`. `edjt_evento_acceso` solo recibe inserciones. No hay ningún `DELETE` ni se usa `edjt_registro_cambio`.
- **Reloj inyectable:** todas las marcas de tiempo (`stp_evento`, `stp_emision`, `stp_expiracion`, `stp_revocacion`, `stp_ultimo_uso`, `stp_modificacion`, `stp_alta`, `iat`, `exp`) salen del bean `Clock`, con precisión de microsegundos, y nunca de `now()` ni de un DEFAULT de la base.
- **Actor (`ref_usuario_alta`/`ref_usuario_modifica`):** la cuenta `dominio\cuenta` del usuario cuando se conoce (login, rotación, logout); `msedj-login` cuando el actor no es el usuario o no se conoce (fallo de una cuenta inexistente, `REUSO`, `USUARIO_INACTIVO`, `VENCIDA`, `DURACION_MAXIMA`).

## Contraseñas

| Formato en `cve_password` | Uso |
|---|---|
| `pbkdf2_sha256$<iteraciones>$<sal>$<hash>` (PBKDF2WithHmacSHA256, sal de 16 bytes, clave de 256 bits, Base64 URL) | **Formato principal.** Es intercambiable con mspua-usuarios (`util/Crypto`, copia corregida; ver su encabezado) |
| `{bcrypt}$2a$...` | **Heredado.** Lo usan los seeds demo locales y una cuenta en Aiven. Se sigue aceptando para validar |

- La validación usa `DelegatingPasswordEncoder`. Los hashes con `{bcrypt}` van a BCrypt; los que no llevan `{id}` van al adaptador PBKDF2 (`setDefaultPasswordEncoderForMatches`). Un formato desconocido o mal formado es simplemente inválido, sin lanzar excepción. Si una contraseña de más de 72 bytes se compara contra un hash BCrypt, el resultado es inválido.
- **Los hashes nuevos son siempre PBKDF2** con `edj.autenticacion.pbkdf2-iteraciones` (600000 por omisión; el servicio no arranca con menos de 120000). La propiedad `edj.autenticacion.bcrypt-costo` **se eliminó**: ya no se generan hashes BCrypt.
- El servicio nunca escribe `cve_password`, ni la devuelve, ni la registra en ningún lugar.

### Utilidad de hash

Lee la contraseña de la consola sin eco o, si no hay consola, de la primera línea de la entrada estándar. **Nunca se pasa como argumento.** Imprime el hash listo para `cve_password`:

```bash
mvn -q -DskipTests package
java -cp target/msedj-login-0.0.1-SNAPSHOT.jar \
     -Dloader.main=mx.gob.imss.edj.login.util.HashContrasena \
     org.springframework.boot.loader.launch.PropertiesLauncher              # opcional: --iteraciones=600000
# Contrasena: ********
# pbkdf2_sha256$600000$...$...
```

No arranca Spring ni se conecta a la base. Sale con código 2 si la contraseña está vacía, pasa de 128 caracteres o los argumentos no son válidos.

## Configuración

Todo secreto llega **solo por variables de entorno** (ver `.env.example`). Nunca se escriben valores en YAML, código ni README.

| Variable | Uso |
|---|---|
| `DB_URL`, `DB_USUARIO`, `DB_CONTRASENA` | Conexión. En Aiven: `jdbc:postgresql://<host>:<puerto>/juridico?sslmode=require` |
| `EDJ_JWT_SECRETO` | Secreto HS256 en **Base64** de al menos 32 bytes aleatorios, por ejemplo `openssl rand -base64 48`. Si falta, es corto o no es Base64, el servicio no arranca y el mensaje indica la causa sin mostrar el valor |
| `SPRING_PROFILES_ACTIVE` | `local` para desarrollo |
| `EDJ_CORS_ORIGENES` | Orígenes del frontend separados por comas (vacío = ninguno; en `local`, `localhost:4200` y `localhost:5173`) |
| `EDJ_FORWARD_HEADERS` | `none` por omisión: la IP es `request.getRemoteAddr()`. Detrás de un proxy o route de confianza usa `native` o `framework` para tomarla de `X-Forwarded-For` |
| `PORT`, `POOL_*`, `EDJ_LOG_SQL` | Opcionales |

En `application.yml`:

- `edj.jwt.expiracion-minutos: 30`, `edj.refresh.expiracion-minutos: 32`, `edj.sesion.duracion-maxima-horas: 12`, `edj.autenticacion.{tipo: base-datos, dominio-por-omision: metro, pbkdf2-iteraciones: 600000, intentos-maximos: 5, ventana-bloqueo-minutos: 15}`.
- Validaciones al arrancar, con un mensaje que nombra la propiedad: refresh mayor que acceso; duración máxima mayor o igual que el refresh; intentos y ventana positivos; iteraciones entre 120000 y 10000000; secreto de al menos 256 bits.
- Esquema `edjbdds` (`currentSchema` y `hibernate.default_schema`). La zona horaria es America/Mexico_City en la JVM (en `main`), en Jackson, en Hibernate y en la sesión (`SET TIME ZONE` al conectar).
- Pool Hikari moderado (1 a 5 conexiones) con tiempos de espera de conexión, validación, socket y keepalive.
- Actuator solo expone `health`, sin detalles. OpenAPI y Swagger UI (`/swagger-ui`) se publican **solo en el perfil `local`**, que además escucha únicamente en 127.0.0.1.
- El SQL de Hibernate sale en el log solo con `EDJ_LOG_SQL=DEBUG` y nunca con los valores de los parámetros.

## Compilar, probar y ejecutar

```bash
# Compilar y ejecutar todas las pruebas (unitarias + integración + puerta JaCoCo 99 % LINE/BRANCH)
export EDJ_PRUEBAS_DB_CONTRASENA=...      # o PGPASSWORD; nunca en archivos
mvn clean verify
```

```bash
# Ejecutar en local contra la base local edj_juridico (perfil local)
export DB_CONTRASENA=...                  # contraseña de tu PostgreSQL local
export EDJ_JWT_SECRETO="$(openssl rand -base64 48)"
export SPRING_PROFILES_ACTIVE=local
java -jar target/msedj-login-0.0.1-SNAPSHOT.jar      # o: mvn spring-boot:run
# Swagger UI: http://127.0.0.1:8080/swagger-ui
```

```bash
# Ejecutar contra Aiven (solo variables de entorno; sin valores en archivos)
export DB_URL='jdbc:postgresql://<host>:<puerto>/juridico?sslmode=require'
export DB_USUARIO=... DB_CONTRASENA=... EDJ_JWT_SECRETO=...
java -jar target/msedj-login-0.0.1-SNAPSHOT.jar
```

**Usuario de conexión.** En desarrollo se usa `avnadmin`, que es administrador. **En cualquier otro ambiente usa un usuario de conexión que no sea owner de las tablas** (solo `SELECT`, `INSERT` y `UPDATE` sobre `edjbdds`, sin `DELETE` ni DDL), como recomienda `db/README.md`.

**Anexo de Aiven.** La base de desarrollo en Aiven ya tiene la columna `cve_password`, pero le faltan el COMMENT de V010 y el índice `ix_evento_acceso_usuario_tipo` (V009) que usa el cálculo del bloqueo por intentos. El DBA los aplica con `db/scripts/aiven/anexo_comentarios_aiven.sql` (idempotente). El servicio funciona sin el índice, pero la consulta del bloqueo no lo aprovecha.

**Usuarios demo (solo en una base local o de pruebas creada con los seeds):** contraseña `Demo.Juridico.2026` (`db/seeds/demo/README.md`). Por ejemplo `metro\admin.demo` / `DEMO00001` (ADMIN, ámbito nacional) o `metro\operativo.demo` / `DEMO00004` (OPERATIVO). Sus hashes siguen en `{bcrypt}`. No es una credencial de ningún ambiente compartido.

### Ejemplos curl

```bash
B=http://127.0.0.1:8080/api/v1/auth
# Login (matrícula, metro\cuenta o cuenta)
curl -s -X POST $B/login -H 'Content-Type: application/json' \
     -d '{"usuario":"metro\\operativo.demo","contrasena":"Demo.Juridico.2026"}'
# Renovar (antes del minuto 30)
curl -s -X POST $B/refresh -H 'Content-Type: application/json' -d '{"refreshToken":"<refreshToken>"}'
# Validar (otros microservicios) y me (frontend)
curl -s -X POST $B/validar -H 'Content-Type: application/json' -d '{"token":"<tokenAcceso>"}'
curl -s $B/me -H 'Authorization: Bearer <tokenAcceso>'
# Cerrar sesión (204)
curl -s -i -X POST $B/logout -H 'Authorization: Bearer <tokenAcceso>' \
     -H 'Content-Type: application/json' -d '{"refreshToken":"<refreshToken>"}'
```

### Pruebas

- **Unitarias (Surefire, `*Test`):** `Crypto` (ida y vuelta, regresión del prefijo, 120000 iteraciones, valores mal formados o nulos, iteraciones fuera de rango), codificador PBKDF2/BCrypt, validador de credenciales, normalización del usuario, JWT (vigencia sin tolerancia, firma, emisor, HS256, claims), refresh y hash, vigencias 30/32 con recorte, configuración (cada regla y el `application.yml` real), filtros (límite de cuerpo, Accept RFC 9110), respuestas de Spring Security, mensajes genéricos, utilidad de hash y `toString` sin secretos.
- **Integración (Failsafe, `*IT`) solo contra PostgreSQL local**, en la base `edj_login_pruebas`. Se crea en cada ejecución desde `db/scripts estables/01_estructura.sql` y `02_datos.sql` (bd-v1.7) y se borra al terminar (`DROP DATABASE ... WITH (FORCE)`). Solo se admiten nombres `edj_login_pruebas*`. Variables: `EDJ_PRUEBAS_DB_URL` (por omisión `jdbc:postgresql://localhost:5432/edj_login_pruebas`), `EDJ_PRUEBAS_DB_USUARIO` (`postgres`), `EDJ_PRUEBAS_DB_CONTRASENA` o `PGPASSWORD` (obligatoria) y `EDJ_PRUEBAS_SCRIPTS` (carpeta de los scripts). El reloj es controlable y monótono; el secreto JWT se genera al azar en cada ejecución.
- **Testcontainers (para después, cuando haya Docker):** agregar `org.testcontainers:postgresql` y `spring-boot-testcontainers`, y en `IntegracionBase` sustituir `BaseDatosPruebas.asegurarCreada()` por un `PostgreSQLContainer("postgres:18")` `@ServiceConnection` que ejecute los dos scripts al iniciar (`withCopyFileToContainer` + `execInContainer psql`). El resto de las pruebas no cambia.

## Diagramas de secuencia

```mermaid
sequenceDiagram
    autonumber
    participant F as Frontend
    participant L as msedj-login
    participant DB as PostgreSQL (edjbdds)
    Note over F,DB: Login
    F->>L: POST /login {usuario, contrasena}
    L->>DB: SELECT edjt_usuario (matrícula, luego dominio+cuenta) FOR UPDATE
    L->>DB: count LOGIN_FALLIDO tras el último LOGIN_OK (15 min)
    alt no existe / no elegible / bloqueado / contraseña incorrecta
        L->>DB: INSERT edjt_evento_acceso LOGIN_FALLIDO (causa)
        L-->>F: 401 "Usuario o contraseña incorrectos"
    else correcto
        L->>DB: roles activos; INSERT edjt_sesion (SHA-256 del refresh, +32 min)
        L->>DB: INSERT LOGIN_OK
        L-->>F: 200 {tokenAcceso (30 min), refreshToken (32 min)}
    end
    Note over F,DB: Refresh con rotación (antes del minuto 30)
    F->>L: POST /refresh {refreshToken}
    L->>DB: SELECT edjt_sesion WHERE hash FOR UPDATE; origen de la cadena (CTE)
    alt vencida o tope de 12 h
        L->>DB: UPDATE revocación (VENCIDA/DURACION_MAXIMA); INSERT REVOCACION
        L-->>F: 401 "Sesión no válida"
    else revocada o ya rotada (reúso)
        L->>DB: UPDATE cadena completa (REUSO); INSERT REUSO_TOKEN
        L-->>F: 401 "Sesión no válida"
    else válida
        L->>DB: UPDATE actual (ROTACION, stp_ultimo_uso); INSERT sesión nueva (id_sesion_anterior)
        L->>DB: INSERT REFRESH
        L-->>F: 200 {tokenAcceso nuevo, refreshToken nuevo}
    end
    Note over F,DB: Logout
    F->>L: POST /logout (Bearer) [refreshToken]
    L->>L: verificar firma, emisor y vigencia del JWT
    L->>DB: SELECT edjt_sesion (sid) FOR UPDATE
    alt ya revocada
        L-->>F: 204
    else activa
        L->>DB: UPDATE revocación (LOGOUT); INSERT LOGOUT
        L-->>F: 204
    end
```

## Integración LDAP futura

`ValidadorCredenciales` es un puerto con una sola implementación en esta fase, `ValidadorCredencialesBaseDatos`, condicionada a `edj.autenticacion.tipo=base-datos`. Para LDAP:

1. Crear `service/impl/ValidadorCredencialesLdap implements ValidadorCredenciales` con `@ConditionalOnProperty(name = "edj.autenticacion.tipo", havingValue = "ldap")`. Debe hacer bind con `dominio\cuenta` (`Usuario.cuentaCompleta()`) y la contraseña; `igualarTiempo` puede hacer un bind ficticio o nada.
2. Agregar su configuración (`edj.ldap.*`) y su dependencia (`spring-ldap-core`), y cambiar `edj.autenticacion.tipo: ldap`.
3. Resolución del usuario, bloqueo, sesiones, tokens y bitácora no cambian. La exigencia de `cve_password` en `causaNoElegible` (`SIN_CONTRASENA`) debe quedar solo para `base-datos` cuando se integre.

## Decisiones

- **Contrato:** éxitos planos, como el brief; errores con `ResponseServiceDto`; `/validar` 401 = `{"valido": false}`; 204 y 406 sin cuerpo.
- **Spring Security** solo aporta el `PasswordEncoder` y la cadena de filtros: sin estado, sin `formLogin`, `httpBasic` ni logout de Spring, CSRF desactivado porque los tokens no viajan en cookies, y `UserDetailsServiceAutoConfiguration` excluida. Los 5 endpoints son públicos a nivel de filtro y validan el token en el servicio; health es público; el resto se deniega con 401 y sobre. `AuthenticationException` → 401 y `AccessDeniedException` → 403, con sobre, nunca 500.
- **Búsqueda por hash:** la sesión se busca por el SHA-256 del refresh token JWT, solo después de verificar su firma. Es seguro porque el JWT lleva un `jti` aleatorio de 256 bits y una firma HMAC: el hash no permite adivinarlo ni da información útil por tiempos. Las comparaciones que hace el servicio (logout, `Crypto`) usan `MessageDigest.isEqual`.
- **IP:** `request.getRemoteAddr()`, normalizada a un literal IPv4/IPv6 sin consultar DNS (`CAST(? AS inet)` mediante `@ColumnTransformer`); si no es un literal válido, se guarda null.
- **JWT `exp`:** comparación estricta (RFC 7519): en el instante exacto de `exp` el token ya no es válido. jjwt admite la igualdad, así que el servicio lo comprueba aparte.
- **Desviaciones del auditor de la Skill (aceptadas por el contrato aprobado):** `server.servlet.context-path` es la raíz, no `/msedj-login`, y las variables son `DB_USUARIO`/`DB_CONTRASENA`, no `DB_USER`/`DB_PASSWORD`. Ambas cosas las fija el brief.

## Pendientes (fuera de alcance)

- Alta, cambio y restablecimiento de contraseña; política de complejidad y caducidad.
- Integración LDAP.
- Rotación del secreto JWT (convivencia de dos claves con `kid`).
- Depuración de sesiones vencidas.
- Cierre de todas las sesiones de un usuario por un administrador.
- Usuario de conexión no administrador en Aiven (hoy `avnadmin`).
- Opción futura: entregar el refresh token en una cookie `HttpOnly; Secure; SameSite=Strict` con ruta `/api/v1/auth`. Exigiría `allowCredentials` en CORS y protección CSRF para `/refresh` y `/logout`.
- Prueba de humo contra Aiven (la hace el coordinador) y medición de memoria y CPU con carga representativa (no se ha medido).
