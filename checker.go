// Motor de verificación PQC.
//
// Intercambio de claves: envía un ClientHello TLS 1.3 sin key_share. Si el
// servidor soporta alguno de los grupos ofrecidos responde HelloRetryRequest
// indicando cuál. Certificado: lee el algoritmo de firma del certificado hoja.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

type group struct {
	id   uint16
	name string
}

// Registro IANA "TLS Supported Groups".
var pqcGroups = []group{
	{0x11EC, "X25519MLKEM768"},
	{0x11EB, "SecP256r1MLKEM768"},
	{0x11ED, "SecP384r1MLKEM1024"},
	{0x0200, "MLKEM512"},
	{0x0201, "MLKEM768"},
	{0x0202, "MLKEM1024"},
	{0x6399, "X25519Kyber768Draft00 (obsoleto)"},
}

var classicGroups = []group{
	{0x001D, "x25519"},
	{0x0017, "secp256r1"},
	{0x0018, "secp384r1"},
	{0x0019, "secp521r1"},
}

// Firmas post-cuánticas: FIPS 204 (ML-DSA) y FIPS 205 (SLH-DSA, .20 a .31).
var pqcSignatures = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

var classicSignatures = map[string]string{
	"1.2.840.113549.1.1.5":  "RSA-SHA1",
	"1.2.840.113549.1.1.10": "RSA-PSS",
	"1.2.840.113549.1.1.11": "RSA-SHA256",
	"1.2.840.113549.1.1.12": "RSA-SHA384",
	"1.2.840.113549.1.1.13": "RSA-SHA512",
	"1.2.840.10045.4.3.2":   "ECDSA-SHA256",
	"1.2.840.10045.4.3.3":   "ECDSA-SHA384",
	"1.2.840.10045.4.3.4":   "ECDSA-SHA512",
	"1.3.101.112":           "Ed25519",
}

func init() {
	for n := 20; n <= 31; n++ {
		pqcSignatures["2.16.840.1.101.3.4.3."+strconv.Itoa(n)] = "SLH-DSA"
	}
}

// SHA-256("HelloRetryRequest"), RFC 8446 sección 4.1.3.
var hrrRandom = sha256.Sum256([]byte("HelloRetryRequest"))

// errRejected: el servidor respondió y rechazó la oferta.
var errRejected = errors.New("oferta rechazada")

// Estados posibles de un sitio.
const (
	statusPQC     = "PQC"
	statusNoPQC   = "SIN_PQC"
	statusNoTLS13 = "SIN_TLS13"
	statusUnknown = "INDETERMINADO"
	statusError   = "ERROR"
)

// Result es el resultado de revisar una URL.
type Result struct {
	Index     int      `json:"indice"`
	URL       string   `json:"url"`
	Host      string   `json:"host"`
	Port      string   `json:"puerto"`
	Status    string   `json:"estado"`
	Groups    []string `json:"grupos_pqc"`
	Preferred string   `json:"grupo_preferido"`
	Signature string   `json:"firma_certificado"`
	PQCCert   bool     `json:"certificado_pqc"`
	Detail    string   `json:"detalle"`
}

// vec antepone la longitud, en size bytes, a los datos (vector TLS).
func vec(size int, data []byte) []byte {
	out := make([]byte, size, size+len(data))
	for i, n := size-1, len(data); i >= 0; i, n = i-1, n>>8 {
		out[i] = byte(n)
	}
	return append(out, data...)
}

func u16list(values []uint16) []byte {
	var out []byte
	for _, v := range values {
		out = binary.BigEndian.AppendUint16(out, v)
	}
	return out
}

func extension(kind uint16, data []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, kind), vec(2, data)...)
}

func clientHello(host string, groups []uint16) []byte {
	var exts []byte
	if net.ParseIP(host) == nil { // SNI no admite direcciones IP
		name := append([]byte{0}, vec(2, []byte(host))...)
		exts = append(exts, extension(0, vec(2, name))...)
	}
	signatures := []uint16{0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
		0x0401, 0x0501, 0x0601, 0x0807, 0x0904, 0x0905, 0x0906}
	exts = append(exts, extension(10, vec(2, u16list(groups)))...)
	exts = append(exts, extension(13, vec(2, u16list(signatures)))...)
	exts = append(exts, extension(43, vec(1, []byte{3, 4}))...) // solo TLS 1.3
	exts = append(exts, extension(51, vec(2, nil))...)          // key_share vacío

	random := make([]byte, 64) // random + session_id
	rand.Read(random)

	body := []byte{3, 3}
	body = append(body, random[:32]...)
	body = append(body, vec(1, random[32:])...)
	body = append(body, vec(2, []byte{0x13, 0x01, 0x13, 0x02, 0x13, 0x03})...)
	body = append(body, vec(1, []byte{0})...)
	body = append(body, vec(2, exts)...)

	handshake := append([]byte{1}, vec(3, body)...)
	return append([]byte{0x16, 3, 1}, vec(2, handshake)...)
}

func readServerHello(r io.Reader) ([]byte, error) {
	var handshake []byte
	header := make([]byte, 5)
	for {
		if _, err := io.ReadFull(r, header); err != nil {
			return nil, fmt.Errorf("sin respuesta TLS: %w", err)
		}
		length := int(binary.BigEndian.Uint16(header[3:]))
		if length > 18432 || (header[0] != 21 && header[0] != 22) {
			return nil, errors.New("la respuesta no es TLS")
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, fmt.Errorf("respuesta TLS incompleta: %w", err)
		}
		if header[0] == 21 {
			if len(payload) < 2 {
				return nil, errors.New("alerta TLS incompleta")
			}
			return nil, fmt.Errorf("%w: alerta TLS %d", errRejected, payload[1])
		}
		handshake = append(handshake, payload...)
		if len(handshake) < 4 {
			continue
		}
		size := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if size > 65536 || handshake[0] != 2 {
			return nil, errors.New("se esperaba ServerHello")
		}
		if len(handshake) >= 4+size {
			return handshake[4 : 4+size], nil
		}
	}
}

// parseServerHello devuelve el grupo elegido en un HelloRetryRequest TLS 1.3.
func parseServerHello(body []byte) (uint16, error) {
	malformed := errors.New("ServerHello mal formado")
	if len(body) < 35 {
		return 0, malformed
	}
	pos := 35 + int(body[34]) + 3 // session_id, cipher suite, compresión
	var version, chosen uint16
	if pos+2 <= len(body) {
		for pos += 2; pos+4 <= len(body); {
			kind := binary.BigEndian.Uint16(body[pos:])
			length := int(binary.BigEndian.Uint16(body[pos+2:]))
			pos += 4
			if pos+length > len(body) {
				return 0, malformed
			}
			if (kind == 43 || kind == 51) && length >= 2 {
				value := binary.BigEndian.Uint16(body[pos:])
				if kind == 43 {
					version = value
				} else {
					chosen = value
				}
			}
			pos += length
		}
	}
	if version != 0x0304 {
		return 0, fmt.Errorf("%w: sin TLS 1.3", errRejected)
	}
	if !slices.Equal(body[2:34], hrrRandom[:]) || chosen == 0 {
		return 0, errors.New("respuesta inesperada (no es HelloRetryRequest)")
	}
	return chosen, nil
}

func dial(ctx context.Context, address string, timeout time.Duration) (net.Conn, error) {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(timeout))
	return conn, nil
}

func probe(ctx context.Context, host, port string, groups []uint16, timeout time.Duration) (uint16, error) {
	conn, err := dial(ctx, net.JoinHostPort(host, port), timeout)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if _, err := conn.Write(clientHello(host, groups)); err != nil {
		return 0, err
	}
	body, err := readServerHello(conn)
	if err != nil {
		return 0, err
	}
	chosen, err := parseServerHello(body)
	if err == nil && !slices.Contains(groups, chosen) {
		err = fmt.Errorf("el servidor eligió un grupo no ofrecido: 0x%04x", chosen)
	}
	return chosen, err
}

// certSignature devuelve el algoritmo de firma del certificado hoja.
// No valida la cadena: es un inventario y no se envían datos.
func certSignature(ctx context.Context, host, port string, timeout time.Duration) (string, bool, error) {
	conn, err := dial(ctx, net.JoinHostPort(host, port), timeout)
	if err != nil {
		return "", false, err
	}
	defer conn.Close()
	client := tls.Client(conn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
	})
	if err := client.HandshakeContext(ctx); err != nil {
		return "", false, err
	}
	certs := client.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", false, errors.New("el servidor no envió certificado")
	}
	// El OID se lee del DER: crypto/x509 no nombra todos los algoritmos.
	var outer struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(certs[0].Raw, &outer); err != nil {
		return "", false, err
	}
	oid := outer.Algorithm.Algorithm.String()
	if name, ok := pqcSignatures[oid]; ok {
		return name, true, nil
	}
	if name, ok := classicSignatures[oid]; ok {
		return name, false, nil
	}
	return oid, false, nil
}

func parseTarget(raw string) (host, port string, err error) {
	text := raw
	if !strings.Contains(text, "://") {
		text = "//" + text
	}
	u, err := url.Parse(text)
	if err != nil {
		return "", "", err
	}
	host = u.Hostname()
	if host == "" {
		return "", "", errors.New("URL sin host")
	}
	if len(host) > 253 || strings.ContainsFunc(host, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", "", errors.New("host no válido (dominios internacionales: usar forma xn--)")
	}
	port = u.Port()
	if port == "" || u.Scheme == "http" { // http:// se revisa igualmente por 443
		return host, "443", nil
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", "", errors.New("puerto no válido")
	}
	return host, port, nil
}

func ids(groups []group) []uint16 {
	out := make([]uint16, len(groups))
	for i, g := range groups {
		out[i] = g.id
	}
	return out
}

// Check revisa una URL.
func Check(ctx context.Context, raw string, timeout time.Duration) Result {
	result := Result{URL: raw, Status: statusError, Groups: []string{}}

	host, port, err := parseTarget(raw)
	if err != nil {
		result.Detail = "URL inválida: " + err.Error()
		return result
	}
	result.Host, result.Port = host, port

	// 1. Línea base: ¿habla TLS 1.3?
	_, err = probe(ctx, host, port, ids(classicGroups), timeout)
	switch {
	case errors.Is(err, errRejected):
		result.Status, result.Detail = statusNoTLS13, err.Error()
	case err != nil:
		result.Detail = err.Error()
		return result
	default:
		// 2. Cada grupo PQC por separado
		var unknown []string
		for _, g := range pqcGroups {
			_, err := probe(ctx, host, port, []uint16{g.id}, timeout)
			if err == nil {
				result.Groups = append(result.Groups, g.name)
			} else if !errors.Is(err, errRejected) {
				unknown = append(unknown, g.name+": "+err.Error())
			}
		}

		// 3. ¿Qué elige el servidor si se ofrece todo?
		all := slices.Concat(pqcGroups, classicGroups)
		if chosen, err := probe(ctx, host, port, ids(all), timeout); err == nil {
			i := slices.IndexFunc(all, func(g group) bool { return g.id == chosen })
			result.Preferred = all[i].name
		}

		switch {
		case len(result.Groups) > 0:
			result.Status = statusPQC
		case len(unknown) > 0:
			result.Status = statusUnknown
		default:
			result.Status = statusNoPQC
		}
		result.Detail = strings.Join(unknown, "; ")
	}

	// 4. Firma del certificado
	result.Signature, result.PQCCert, err = certSignature(ctx, host, port, timeout)
	if err != nil {
		if result.Detail != "" {
			result.Detail += "; "
		}
		result.Detail += "certificado: " + err.Error()
	}
	return result
}
