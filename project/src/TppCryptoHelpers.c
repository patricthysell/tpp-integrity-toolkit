#include "TppCryptoHelpers.h"

#include <stdlib.h>
#include <string.h>

/* Internal mapping helper for base64 characters. */
static int tppCryptoBase64Index(unsigned char value)
{
	if ((value >= 'A') && (value <= 'Z')) {
		return (int)(value - 'A');
	}
	if ((value >= 'a') && (value <= 'z')) {
		return (int)(value - 'a' + 26);
	}
	if ((value >= '0') && (value <= '9')) {
		return (int)(value - '0' + 52);
	}
	if (value == '+') {
		return 62;
	}
	if (value == '/') {
		return 63;
	}
	return -1;
}

unsigned short tppCryptoBase64Decode(const unsigned char* input,
    size_t length,
    unsigned char** output,
    size_t* outputLength)
{
	unsigned char* buffer;
	unsigned int quartet[4];
	unsigned int quartetIndex = 0U;
	size_t estimate;
	size_t outIndex = 0U;
	unsigned short status = TPP_CRYPTO_STATUS_OK;
	size_t i;

	if ((input == 0) || (output == 0) || (outputLength == 0)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	estimate = ((length + 3U) / 4U) * 3U;
	if (estimate == 0U) {
		estimate = 3U;
	}
	buffer = (unsigned char*)malloc(estimate);
	if (buffer == 0) {
		return TPP_CRYPTO_STATUS_NO_MEMORY;
	}

	quartet[0] = quartet[1] = quartet[2] = quartet[3] = 0U;

	for (i = 0U; i < length; ++i) {
		unsigned char ch = input[i];
		if ((ch == '\r') || (ch == '\n') || (ch == '\t') || (ch == ' ')) {
			continue;
		}
		if (ch == '=') {
			quartet[quartetIndex++] = 64U;
		} else {
			int index = tppCryptoBase64Index(ch);
			if (index < 0) {
				status = TPP_CRYPTO_STATUS_INVALID;
				break;
			}
			quartet[quartetIndex++] = (unsigned int)index;
		}

		if (quartetIndex == 4U) {
			unsigned int triple;
			quartetIndex = 0U;
			if ((quartet[0] == 64U) || (quartet[1] == 64U)) {
				status = TPP_CRYPTO_STATUS_INVALID;
				break;
			}

			triple = (quartet[0] << 18U) | (quartet[1] << 12U);
			if (quartet[2] != 64U) {
				triple |= (quartet[2] << 6U);
			}
			if (quartet[3] != 64U) {
				triple |= quartet[3];
			}

			if ((outIndex + 2U) >= estimate) {
				unsigned char* resized;
				size_t newEstimate = estimate * 2U;
				if (newEstimate < estimate) {
					status = TPP_CRYPTO_STATUS_INVALID;
					break;
				}
				resized = (unsigned char*)realloc(buffer, newEstimate);
				if (resized == 0) {
					status = TPP_CRYPTO_STATUS_NO_MEMORY;
					break;
				}
				buffer = resized;
				estimate = newEstimate;
			}

			buffer[outIndex++] = (unsigned char)((triple >> 16U) & 0xFFU);
			if (quartet[2] != 64U) {
				buffer[outIndex++] = (unsigned char)((triple >> 8U) & 0xFFU);
			}
			if (quartet[3] != 64U) {
				buffer[outIndex++] = (unsigned char)(triple & 0xFFU);
			}
		}
	}

	if (status != TPP_CRYPTO_STATUS_OK) {
		if (buffer != 0) {
			memset(buffer, 0, estimate);
			free(buffer);
		}
		return status;
	}

	if (quartetIndex != 0U) {
		unsigned int triple = 0U;
		unsigned int valid = 0U;
		unsigned int j;

		if (quartetIndex == 1U) {
			status = TPP_CRYPTO_STATUS_INVALID;
		} else {
			for (j = quartetIndex; j < 4U; ++j) {
				quartet[j] = 64U;
			}
			triple = (quartet[0] << 18U) | (quartet[1] << 12U);
			if (quartet[2] != 64U) {
				triple |= (quartet[2] << 6U);
				++valid;
			}
			if (quartet[3] != 64U) {
				triple |= quartet[3];
				++valid;
			}

			if ((quartet[0] == 64U) || (quartet[1] == 64U)) {
				status = TPP_CRYPTO_STATUS_INVALID;
			}

			if (status == TPP_CRYPTO_STATUS_OK) {
				buffer[outIndex++] = (unsigned char)((triple >> 16U) & 0xFFU);
				if (valid > 0U) {
					buffer[outIndex++] = (unsigned char)((triple >> 8U) & 0xFFU);
				}
				if (valid > 1U) {
					buffer[outIndex++] = (unsigned char)(triple & 0xFFU);
				}
			}
		}

		if (status != TPP_CRYPTO_STATUS_OK) {
			memset(buffer, 0, estimate);
			free(buffer);
			return status;
		}
	}

	if (outIndex < estimate) {
		memset(buffer + outIndex, 0, estimate - outIndex);
	}

	*output = buffer;
	*outputLength = outIndex;
	return TPP_CRYPTO_STATUS_OK;
}

unsigned short tppCryptoDecodePemBlock(const unsigned char* pem,
    size_t length,
    const char* beginMarker,
    const char* endMarker,
    unsigned char** derOut,
    size_t* derLength)
{
	const char* pemText = (const char*)pem;
	const char* begin;
	const char* end;
	unsigned short status;

	if ((pem == 0) || (derOut == 0) || (derLength == 0) || (beginMarker == 0) || (endMarker == 0)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	if (length == 0U) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	begin = strstr(pemText, beginMarker);
	if (begin == 0) {
		return TPP_CRYPTO_STATUS_INVALID;
	}
	begin += strlen(beginMarker);

	end = strstr(begin, endMarker);
	if (end == 0) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	status = tppCryptoBase64Decode((const unsigned char*)begin, (size_t)(end - begin), derOut, derLength);
	return status;
}

static int tppCryptoDerReadLength(const unsigned char** cursor, size_t* remaining, size_t* length)
{
	unsigned char first;
	unsigned char count;
	size_t value = 0U;

	if ((cursor == 0) || (remaining == 0) || (length == 0) || (*cursor == 0) || (*remaining == 0U)) {
		return 0;
	}

	first = **cursor;
	++(*cursor);
	--(*remaining);

	if (first < 0x80U) {
		*length = first;
		return 1;
	}

	count = (unsigned char)(first & 0x7FU);
	if ((count == 0U) || (count > sizeof(size_t)) || (count > *remaining)) {
		return 0;
	}

	while (count > 0U) {
		value = (value << 8U) | **cursor;
		++(*cursor);
		--(*remaining);
		--count;
	}

	*length = value;
	return (*length <= *remaining) ? 1 : 0;
}

static int tppCryptoDerReadTlv(const unsigned char** cursor,
    size_t* remaining,
    unsigned char tag,
    const unsigned char** value,
    size_t* length)
{
	if ((cursor == 0) || (remaining == 0) || (value == 0) || (length == 0) || (*cursor == 0) || (*remaining == 0U)) {
		return 0;
	}

	if (**cursor != tag) {
		return 0;
	}
	++(*cursor);
	--(*remaining);

	if (!tppCryptoDerReadLength(cursor, remaining, length)) {
		return 0;
	}
	if (*length > *remaining) {
		return 0;
	}

	*value = *cursor;
	*cursor += *length;
	*remaining -= *length;
	return 1;
}

unsigned short tppCryptoParsePkcs8Ed25519(const unsigned char* der,
    size_t length,
    unsigned char seed[32])
{
	const unsigned char* cursor = der;
	size_t remaining = length;
	const unsigned char* sequence;
	size_t sequenceLength;
	const unsigned char* innerCursor;
	size_t innerRemaining;
	const unsigned char* value;
	size_t valueLength;

	if ((der == 0) || (seed == 0)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	if (!tppCryptoDerReadTlv(&cursor, &remaining, 0x30U, &sequence, &sequenceLength)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	innerCursor = sequence;
	innerRemaining = sequenceLength;

	if (!tppCryptoDerReadTlv(&innerCursor, &innerRemaining, 0x02U, &value, &valueLength)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}
	if ((valueLength != 1U) || (value[0] != 0U)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	if (!tppCryptoDerReadTlv(&innerCursor, &innerRemaining, 0x30U, &value, &valueLength)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	cursor = value;
	remaining = valueLength;
	if (!tppCryptoDerReadTlv(&cursor, &remaining, 0x06U, &value, &valueLength)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}
	if ((valueLength != 3U) || (value[0] != 0x2BU) || (value[1] != 0x65U) || (value[2] != 0x70U)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	if (remaining > 0U) {
		if ((*cursor == 0x05U) && (remaining >= 2U) && (cursor[1] == 0U)) {
			cursor += 2U;
			remaining -= 2U;
		}
	}

	if (!tppCryptoDerReadTlv(&innerCursor, &innerRemaining, 0x04U, &value, &valueLength)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	if (valueLength == 32U) {
		memcpy(seed, value, 32U);
	} else if ((valueLength >= 34U) && (value[0] == 0x04U) && (value[1] == 0x20U)) {
		memcpy(seed, value + 2U, 32U);
	} else {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	return TPP_CRYPTO_STATUS_OK;
}

unsigned short tppCryptoParseSpkiEd25519(const unsigned char* der,
    size_t length,
    unsigned char publicKey[32])
{
	const unsigned char* cursor = der;
	size_t remaining = length;
	const unsigned char* sequence;
	size_t sequenceLength;
	const unsigned char* innerCursor;
	size_t innerRemaining;
	const unsigned char* value;
	size_t valueLength;

	if ((der == 0) || (publicKey == 0)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	if (!tppCryptoDerReadTlv(&cursor, &remaining, 0x30U, &sequence, &sequenceLength)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	innerCursor = sequence;
	innerRemaining = sequenceLength;

	if (!tppCryptoDerReadTlv(&innerCursor, &innerRemaining, 0x30U, &value, &valueLength)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	cursor = value;
	remaining = valueLength;
	if (!tppCryptoDerReadTlv(&cursor, &remaining, 0x06U, &value, &valueLength)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}
	if ((valueLength != 3U) || (value[0] != 0x2BU) || (value[1] != 0x65U) || (value[2] != 0x70U)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	if (remaining > 0U) {
		if ((*cursor == 0x05U) && (remaining >= 2U) && (cursor[1] == 0U)) {
			cursor += 2U;
			remaining -= 2U;
		}
	}

	if (!tppCryptoDerReadTlv(&innerCursor, &innerRemaining, 0x03U, &value, &valueLength)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	if ((valueLength < 33U) || (value[0] != 0U)) {
		return TPP_CRYPTO_STATUS_INVALID;
	}

	memcpy(publicKey, value + 1U, 32U);
	return TPP_CRYPTO_STATUS_OK;
}

size_t tppCryptoBase64EncodedLength(size_t length)
{
	return ((length + 2U) / 3U) * 4U;
}

void tppCryptoBase64Encode(unsigned char* output,
    const unsigned char* input,
    size_t length)
{
	static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	size_t index = 0U;
	size_t outIndex = 0U;

	while ((length - index) >= 3U) {
		unsigned int block = (unsigned int)input[index] << 16U;
		block |= (unsigned int)input[index + 1U] << 8U;
		block |= input[index + 2U];
		output[outIndex++] = (unsigned char)alphabet[(block >> 18U) & 0x3FU];
		output[outIndex++] = (unsigned char)alphabet[(block >> 12U) & 0x3FU];
		output[outIndex++] = (unsigned char)alphabet[(block >> 6U) & 0x3FU];
		output[outIndex++] = (unsigned char)alphabet[block & 0x3FU];
		index += 3U;
	}

	if ((length - index) == 1U) {
		unsigned int block = (unsigned int)input[index] << 16U;
		output[outIndex++] = (unsigned char)alphabet[(block >> 18U) & 0x3FU];
		output[outIndex++] = (unsigned char)alphabet[(block >> 12U) & 0x3FU];
		output[outIndex++] = '=';
		output[outIndex++] = '=';
	} else if ((length - index) == 2U) {
		unsigned int block = ((unsigned int)input[index] << 16U) | ((unsigned int)input[index + 1U] << 8U);
		output[outIndex++] = (unsigned char)alphabet[(block >> 18U) & 0x3FU];
		output[outIndex++] = (unsigned char)alphabet[(block >> 12U) & 0x3FU];
		output[outIndex++] = (unsigned char)alphabet[(block >> 6U) & 0x3FU];
		output[outIndex++] = '=';
	}
}
