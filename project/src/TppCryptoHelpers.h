#ifndef TPP_CRYPTO_HELPERS_H
#define TPP_CRYPTO_HELPERS_H

#include <stddef.h>

#define TPP_CRYPTO_STATUS_OK 0U
#define TPP_CRYPTO_STATUS_INVALID 1U
#define TPP_CRYPTO_STATUS_NO_MEMORY 2U

/*
 * Utility declarations for translating PEM-wrapped Ed25519 keys and base64
 * signatures into the raw byte slices required by Monocypher.
 */

/*
 * Decodes a base64-encoded blob. Whitespace is ignored. The function allocates
 * a fresh buffer and returns it via output/outputLength. Callers must free the
 * buffer with free() when done.
 */
unsigned short tppCryptoBase64Decode(const unsigned char* input,
    size_t length,
    unsigned char** output,
    size_t* outputLength);

/*
 * Extracts the DER payload from a PEM section identified by begin/end markers
 * and decodes it via base64. The resulting buffer is heap allocated.
 */
unsigned short tppCryptoDecodePemBlock(const unsigned char* pem,
    size_t length,
    const char* beginMarker,
    const char* endMarker,
    unsigned char** derOut,
    size_t* derLength);

/*
 * Parses a PKCS#8 (PrivateKeyInfo) structure carrying an Ed25519 private key
 * and copies the 32-byte seed into the supplied array.
 */
unsigned short tppCryptoParsePkcs8Ed25519(const unsigned char* der,
    size_t length,
    unsigned char seed[32]);

/*
 * Parses a SubjectPublicKeyInfo structure for Ed25519 and extracts the
 * contained 32-byte public key into the supplied array.
 */
unsigned short tppCryptoParseSpkiEd25519(const unsigned char* der,
    size_t length,
    unsigned char publicKey[32]);

/*
 * Computes the number of base64 characters required to represent a binary
 * payload (without a null terminator). Useful when sizing output buffers.
 */
size_t tppCryptoBase64EncodedLength(size_t length);

/*
 * Encodes a binary payload into base64 using the standard alphabet. The caller
 * supplies a buffer of at least tppCryptoBase64EncodedLength(length)+1 bytes
 * and can add a terminator if required.
 */
void tppCryptoBase64Encode(unsigned char* output,
    const unsigned char* input,
    size_t length);

/*
 * Serialises the 32-byte Ed25519 seed as a PKCS#8 (PrivateKeyInfo) DER blob.
 * The caller owns the returned buffer and must release it with free().
 */
unsigned short tppCryptoEncodePkcs8Ed25519(const unsigned char seed[32],
    unsigned char** derOut,
    size_t* derLength);

/*
 * Wraps a 32-byte Ed25519 public key in a SubjectPublicKeyInfo DER wrapper.
 * The caller owns the returned buffer and must release it with free().
 */
unsigned short tppCryptoEncodeSpkiEd25519(const unsigned char publicKey[32],
    unsigned char** derOut,
    size_t* derLength);

/*
 * Emits a PEM string for a DER payload using the supplied BEGIN/END markers.
 */
unsigned short tppCryptoEncodePem(const char* beginMarker,
    const char* endMarker,
    const unsigned char* der,
    size_t derLength,
    unsigned char** pemOut,
    size_t* pemLength);

#endif /* TPP_CRYPTO_HELPERS_H */
