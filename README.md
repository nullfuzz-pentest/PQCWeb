# Verificador de criptografía post-cuántica (PQC)

Revisa, a partir de una lista de URLs, si cada sitio soporta criptografía post-cuántica:

- **Intercambio de claves TLS 1.3:** grupos híbridos ML-KEM (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), ML-KEM puro y el borrador obsoleto `X25519Kyber768Draft00`.
- **Certificado:** si la firma del certificado hoja usa ML-DSA o SLH-DSA.

Hay dos formas de usarlo, independientes entre sí:

| Herramienta | Archivos | Requisito |
|---|---|---|
| Dashboard web | `main.go`, `checker.go`, `web/index.html` | Go 1.26 o superior para compilar |
| Línea de comandos | `pqc_check.py` | Python 3.9 o superior, sin paquetes adicionales |

> **Uso autorizado:** la herramienta abre varias conexiones a cada sitio. Analiza solo sistemas propios o para los que tengas permiso.

## Dashboard web

Ejecuta los comandos desde la carpeta del proyecto. El dashboard queda en <http://127.0.0.1:8000> y se detiene con `Ctrl+C`.

### Windows (PowerShell)

1. Instala Go desde <https://go.dev/dl/> o con winget:

   ```powershell
   winget install GoLang.Go
   ```

2. Abre una terminal nueva, compila y ejecuta:

   ```powershell
   go build -o pqcdash.exe .
   .\pqcdash.exe
   ```

Si PowerShell no reconoce `go`, usa la ruta completa:

```powershell
& 'C:\Program Files\Go\bin\go.exe' build -o pqcdash.exe .
```

### Linux

1. Instala Go siguiendo <https://go.dev/doc/install>. El paquete de tu distribución puede traer una versión anterior; compruébalo con `go version`.

2. Compila y ejecuta:

   ```bash
   go build -o pqcdash .
   ./pqcdash
   ```

En un servidor sin entorno gráfico usa `./pqcdash --no-abrir`.

### macOS

1. Instala Go con Homebrew o con el instalador de <https://go.dev/dl/>:

   ```bash
   brew install go
   ```

2. Compila y ejecuta:

   ```bash
   go build -o pqcdash .
   ./pqcdash
   ```

### Compilar para otro sistema

El binario incluye la interfaz web y no necesita Go en el equipo de destino.

En Linux o macOS:

```bash
GOOS=windows GOARCH=amd64 go build -o pqcdash.exe .
GOOS=linux   GOARCH=amd64 go build -o pqcdash-linux .
GOOS=darwin  GOARCH=arm64 go build -o pqcdash-macos .   # Apple Silicon
GOOS=darwin  GOARCH=amd64 go build -o pqcdash-macos-intel .
```

En Windows (PowerShell):

```powershell
$env:GOOS='linux'; $env:GOARCH='amd64'; go build -o pqcdash-linux .
Remove-Item Env:GOOS, Env:GOARCH
```

En Linux y macOS, da permiso de ejecución al binario copiado: `chmod +x pqcdash-linux`.

### Opciones

| Opción | Valor por defecto | Descripción |
|---|---|---|
| `--puerto` | `8000` | Puerto local |
| `--no-abrir` | desactivado | No abrir el navegador al iniciar |

### Cómo usarlo

1. Pega las URLs, elige un archivo o arrástralo al cuadro de texto (`.txt` o `.csv` de una columna).
2. Ajusta **Hilos** (sitios en paralelo, máximo 100) y **Timeout** (segundos por conexión, máximo 60).
3. Pulsa **Analizar**. Los resultados aparecen a medida que termina cada sitio.
4. Filtra con las tarjetas de estado o el buscador, y exporta a CSV o JSON.

Admite hasta 10 000 URLs por análisis. Los resultados se guardan solo en memoria: **expórtalos antes de recargar la página o cerrar el programa**.

## Línea de comandos (Python)

Windows:

```powershell
python pqc_check.py urls.txt
```

Linux y macOS:

```bash
python3 pqc_check.py urls.txt
```

Con exportación y más hilos:

```bash
python3 pqc_check.py urls.txt -t 30 --timeout 5 --csv resultado.csv --json resultado.json
```

| Opción | Valor por defecto | Descripción |
|---|---|---|
| `-t`, `--hilos` | `10` | Sitios en paralelo |
| `--timeout` | `8` | Segundos por conexión |
| `--csv` | | Guardar resultados en CSV |
| `--json` | | Guardar resultados en JSON |

El progreso se escribe en `stderr` y la tabla final en `stdout`.

## Formato de la lista

Una URL, dominio o IP por línea. Las líneas vacías y las que empiezan con `#` se ignoran.

```text
# Una URL o dominio por línea
https://www.cloudflare.com
github.com
192.0.2.10
intranet.ejemplo.local:8443
```

- Sin puerto se usa el 443.
- Las URLs `http://` se revisan siempre en el 443, aunque indiquen otro puerto.
- El dashboard ignora una primera línea `url` (cabecera de CSV); el script de Python no.
- En el dashboard, los dominios internacionales deben escribirse en formato `xn--`.

## Resultados

| Estado | Significado |
|---|---|
| `PQC` | Acepta al menos un grupo post-cuántico |
| `SIN_PQC` | Tiene TLS 1.3 y rechaza todos los grupos post-cuánticos |
| `SIN_TLS13` | No negocia TLS 1.3, por lo que no puede usar PQC en el intercambio de claves |
| `INDETERMINADO` | Ningún grupo PQC confirmado y alguna prueba falló; no equivale a "sin PQC" |
| `ERROR` | No se pudo conectar, la URL no es válida o la respuesta no es TLS |

El **grupo preferido** es el que elige el servidor cuando se le ofrecen todos, clásicos y post-cuánticos.

## Cómo funciona

Se envía un `ClientHello` TLS 1.3 sin `key_share`. Si el servidor soporta alguno de los grupos ofrecidos, responde con un `HelloRetryRequest` que indica cuál. Así no hace falta una biblioteca con soporte PQC.

## Limitaciones

- La prueba termina en el `HelloRetryRequest`: confirma que el servidor elige el grupo, no que complete el handshake.
- Solo se revisa el certificado hoja, no la cadena. Un servidor con certificados duales puede entregar el clásico.
- La cadena del certificado no se valida: es un inventario, no una auditoría de confianza.
- Se mide el equipo que responde en ese host y puerto (CDN, balanceador o proxy), no los servidores que haya detrás.
- Solo TCP. No revisa HTTP/3 (QUIC), no sigue redirecciones y no usa el proxy del sistema.

## Seguridad del dashboard

El dashboard **no tiene autenticación** y abre conexiones a cualquier host que se le indique. Por eso escucha únicamente en `127.0.0.1`. No lo publiques en la red mediante un proxy o redirección de puertos sin añadir control de acceso.

Para usarlo desde un servidor remoto, crea un túnel SSH usando el mismo puerto en ambos extremos y abre <http://127.0.0.1:8000> en tu equipo:

```bash
ssh -L 8000:127.0.0.1:8000 usuario@servidor
```

## Pruebas

```bash
go vet ./...
go test ./...
```

Las pruebas levantan servidores TLS locales. Los mensajes `TLS handshake error` que aparecen con `go test -v` son esperados.
