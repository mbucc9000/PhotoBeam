// pb_x509.h: minimal X.509 v3 certificate builder (DER) for PhotoBeam's HTTPS. Portable C99 (also built with gcc
// on Linux for tests). No allocation and no I/O: everything goes into caller buffers. The caller owns the keys and
// signs through a callback (on iOS: SecKeyRawSign), so no RSA or SHA-256 code lives here, only a small SHA-1 for
// the key identifiers.
//
// Two profiles, picked by pb_x509_params.is_ca:
//   CA      self-signed root. basicConstraints critical CA:TRUE pathlen 0, keyUsage critical keyCertSign+cRLSign,
//           subjectKeyIdentifier, nameConstraints critical permitting only iPAddress 10.0.0.0/8, 172.16.0.0/12,
//           192.168.0.0/16, 169.254.0.0/16 and dNSName "local" (matches "<anything>.local"). A leaked CA key can
//           therefore not vouch for a public address or name in any client that enforces name constraints.
//   server  basicConstraints critical CA:FALSE, keyUsage critical digitalSignature+keyEncipherment, extendedKeyUsage
//           serverAuth, subjectKeyIdentifier, authorityKeyIdentifier (keyIdentifier = the issuer's key id), and
//           subjectAltName with the iPAddress and dNSName entries (at least one). Validity at most 397 days.
// Both: version 3, sha256WithRSAEncryption (NULL params), rsaEncryption SubjectPublicKeyInfo (NULL params), names
// as O then CN (UTF8String), times as UTCTime for 1950..2049 and GeneralizedTime otherwise, always "Z".
// Also here: pb_x509_csr (a PKCS#10 request for the public Let's Encrypt certificate) and pb_tls_sni (the SNI host
// name peeked from a ClientHello, to pick that certificate or the private-CA one).
#ifndef PB_X509_H
#define PB_X509_H

#include <stddef.h>
#include <stdint.h>

// Plenty for either profile with RSA-4096 keys and about 100 SAN entries (a CA or a server certificate with a
// couple of names and RSA-2048 keys is about 1 KB).
#define PB_X509_BUF 8192

// Signs `data` (the DER TBSCertificate) with the issuer's private key: RSA PKCS#1 v1.5 over SHA-256. On iOS:
// CC_SHA256(data), pb_x509_digestinfo_sha256, then SecKeyRawSign(key, kSecPaddingPKCS1, digestInfo, 51, ...).
// `data` and `sig` point into pb_x509_make's `out` buffer (they don't overlap); don't keep either pointer.
// Returns 0 and sets *sig_len (1..sig_cap), else -1. A signature shorter than the issuer's modulus (leading zero
// bytes dropped) is left-padded back to the modulus size by pb_x509_make; a longer one is an error.
typedef int (*pb_x509_sign_fn)(void *ctx, const uint8_t *data, size_t len, uint8_t *sig, size_t sig_cap,
                               size_t *sig_len);

typedef struct {
	const uint8_t *serial; size_t serial_len;     // big-endian, 1..20 bytes; leading zero bytes are dropped, a 0x00
	                                              // is added when the high bit is set, and the encoded INTEGER must
	                                              // stay <= 20 bytes (RFC 5280), so use 16 random bytes. Not zero.
	const char *subject_cn, *subject_o;           // UTF-8, 1..64 characters each (X.520 upper bound); o may be NULL
	const char *issuer_cn, *issuer_o;             // the same strings as the issuer's subject (equal for the CA)
	int64_t not_before, not_after;                // Unix seconds, UTC; years 1950..9999; not_before < not_after;
	                                              // server certificate: not_after - not_before <= 397 days
	const uint8_t *rsa_pub; size_t rsa_pub_len;   // subject's key: PKCS#1 RSAPublicKey DER, modulus >= 2048 bits
	const uint8_t *issuer_rsa_pub; size_t issuer_rsa_pub_len;   // issuer's key (the same for the CA): AKI and
	                                              // the signature size
	int is_ca;                                    // 1: the CA profile, self-signed only (issuer_cn/o and the
	                                              // issuer key must equal the subject's; no SAN), 0: server
	// Server SAN. Always include at least one dNSName ("<host>.local"): with IP entries only, OpenSSL checks a
	// host-name-looking CN ("192.168.1.20") against the CA's dNSName constraint and fails the chain
	// (tests/host/x509check.sh, ip_only). Python cryptography accepts it; Apple is untested.
	const uint32_t *san_ipv4; size_t san_ipv4_count;   // host byte order (0xC0A80114 = 192.168.1.20)
	const char *const *san_dns; size_t san_dns_count;  // ASCII host names: letters, digits, '-' and '.', labels of
	                                              // 1..63 not starting or ending with '-', 1..253 in all
	                                              // (server: 1..2048 SAN entries in all, at most 1024 of each)
} pb_x509_params;

// Builds the whole certificate DER into out[0..cap). Returns 0 and sets *out_len, or -1 on bad input, a full buffer
// (nothing is written past cap) or a failed signature. On -1 the contents of out are unspecified.
int pb_x509_make(const pb_x509_params *p, pb_x509_sign_fn sign, void *ctx, uint8_t *out, size_t cap,
                 size_t *out_len);

// PKCS#10 certificate request for an ACME CA (Let's Encrypt through lego --csr), DER into out[0..cap):
//   version 0, subject CN=cn only, rsaEncryption SubjectPublicKeyInfo of rsa_pub, one extensionRequest attribute
//   holding a single non-critical subjectAltName with dns[0..dns_count) as dNSName entries in that order,
//   sha256WithRSAEncryption signed by `sign` with the private key of rsa_pub (as in pb_x509_make; the signature is
//   as long as rsa_pub's modulus).
// Rules: dns_count 1..100 (Let's Encrypt's limit); every name a host name as for san_dns and all lowercase (the
// order lego builds and the certificate then match the CSR exactly); cn is one of the dns entries (so it is also
// <= 64 bytes, Let's Encrypt's CN limit); rsa_pub modulus >= 2048 bits (Let's Encrypt takes 2048, 3072 and 4096).
// Returns 0 and sets *out_len, or -1 on bad input, a full buffer (nothing is written past cap) or a failed
// signature. A 2048-bit request with one name is about 650 bytes; PB_X509_BUF is plenty.
int pb_x509_csr(const char *cn, const char *const *dns, size_t dns_count, const uint8_t *rsa_pub, size_t rsa_pub_len,
                pb_x509_sign_fn sign, void *ctx, uint8_t *out, size_t cap, size_t *out_len);

// Server name (SNI) from the start of a TLS connection, for picking a certificate before the TLS library runs.
// buf/len: the bytes peeked so far (recv MSG_PEEK; nothing is consumed). Only the first TLS record is read: header
// (type 22, version 3.x, length 4..16384), handshake type 1, legacy_version 3.x, random, session id <= 32, cipher
// suites (even, >= 2), compression methods (>= 1), extensions. The host_name of the server_name extension is
// copied lowercased and NUL-terminated into out; outcap must be >= PB_TLS_SNI_CAP. Never reads past buf[len).
// Returns
//    1  found: out holds a valid host name (LDH labels of 1..63 not starting or ending with '-', 1..253 bytes)
//    0  no server_name: a complete ClientHello without one, or a ClientHello longer than the first record (it
//       continues in a second record, > 16 KB) whose first record has none
//   -1  need more bytes: the first record is not complete yet. pb_tls_sni_need(buf, len) is the total the first
//       record needs (5 + its length, at most PB_TLS_PEEK_MAX); peek again once that many bytes have arrived
//   -2  not TLS (e.g. plain HTTP: buf[0] != 0x16) or malformed, including a server_name that is not a valid host
//       name, two host_names or two server_name extensions; also out == NULL or outcap < PB_TLS_SNI_CAP
// out is "" unless 1 is returned. The answer for a prefix is final once it is not -1 (a non-TLS first byte is -2 at
// len 1). A client that never completes the record keeps returning -1: use a read timeout.
#define PB_TLS_SNI_CAP 254          // 253 + NUL
#define PB_TLS_PEEK_MAX (5 + 16384) // header + the largest TLSPlaintext record
int pb_tls_sni(const uint8_t *buf, size_t len, char *out, size_t outcap);

// Bytes the first TLS record needs in total: 5 while len < 5, else 5 + the record length from the header.
size_t pb_tls_sni_need(const uint8_t *buf, size_t len);

// The DER DigestInfo for SHA-256 around a 32-byte hash (19-byte prefix + hash = 51 bytes) into out[51].
void pb_x509_digestinfo_sha256(const uint8_t hash[32], uint8_t out[51]);

// SHA-1 of the RSAPublicKey DER, i.e. of the subjectPublicKey BIT STRING contents (RFC 5280 key id, method 1).
void pb_x509_key_id(const uint8_t *rsa_pub, size_t len, uint8_t out[20]);

// SHA-1 of any data (exposed for tests; the key id is pb_x509_sha1 of the RSAPublicKey).
void pb_x509_sha1(const void *data, size_t len, uint8_t out[20]);

// Standard base64 (with '=' padding, no line breaks), NUL-terminated. Needs cap >= 4 * ((len + 2) / 3) + 1.
// Returns 0 and sets *out_len (without the NUL), or -1 when cap is too small.
int pb_x509_base64(const uint8_t *in, size_t len, char *out, size_t cap, size_t *out_len);

// PEM armor: "-----BEGIN <label>-----\n", base64 in 64-character lines, "-----END <label>-----\n", NUL-terminated.
// label is e.g. "CERTIFICATE". Returns 0 and sets *out_len (without the NUL), or -1 when cap is too small.
int pb_x509_pem(const char *label, const uint8_t *der, size_t len, char *out, size_t cap, size_t *out_len);

#endif
