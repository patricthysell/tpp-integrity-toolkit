#include <TppSign.h>
#include <stdlib.h>
#include <string.h>

#include "monocypher-4.0.2/src/monocypher.h"
#include "monocypher-4.0.2/src/optional/monocypher-ed25519.h"
#include "TppCryptoHelpers.h"

#define TPPVERIFY_MAX_INSTANCES 8U
#define TPPVERIFY_CHUNK_SIZE (500UL * 1024UL)

#define TPPVERIFY_STATUS_OK 0U
#define TPPVERIFY_STATUS_INVALID_INPUT 0x7200U
#define TPPVERIFY_STATUS_NO_MEMORY 0x7201U
#define TPPVERIFY_STATUS_CRYPTO_BASE 0xE100U
#define TPPVERIFY_STATUS_CRYPTO_DECODE (TPPVERIFY_STATUS_CRYPTO_BASE | 0x0001U)
#define TPPVERIFY_STATUS_CRYPTO_KEY (TPPVERIFY_STATUS_CRYPTO_BASE | 0x0002U)
#define TPPVERIFY_STATUS_CRYPTO_SIGNATURE (TPPVERIFY_STATUS_CRYPTO_BASE | 0x0003U)

#define TPPVERIFY_STATE_IDLE 0U
#define TPPVERIFY_STATE_VALIDATE 1U
#define TPPVERIFY_STATE_PREPARE_CONTEXT 2U
#define TPPVERIFY_STATE_OPEN_KEY 3U
#define TPPVERIFY_STATE_READ_KEY 4U
#define TPPVERIFY_STATE_CLOSE_KEY 5U
#define TPPVERIFY_STATE_INIT_VERIFIER 6U
#define TPPVERIFY_STATE_OPEN_DATA 7U
#define TPPVERIFY_STATE_READ_DATA 8U
#define TPPVERIFY_STATE_CLOSE_DATA 9U
#define TPPVERIFY_STATE_FINALIZE_DIGEST 10U
#define TPPVERIFY_STATE_OPEN_SIGNATURE 11U
#define TPPVERIFY_STATE_READ_SIGNATURE 12U
#define TPPVERIFY_STATE_CLOSE_SIGNATURE 13U
#define TPPVERIFY_STATE_DECODE_SIGNATURE 14U
#define TPPVERIFY_STATE_VERIFY_SIGNATURE 15U
#define TPPVERIFY_STATE_COMPLETE 16U
#define TPPVERIFY_STATE_ERROR_CLEANUP 240U
#define TPPVERIFY_STATE_ERROR 241U

typedef struct {
	FileOpen_typ keyOpen;
	FileReadEx_typ keyRead;
	FileClose_typ keyClose;

	FileOpen_typ dataOpen;
	FileReadEx_typ dataRead;
	FileClose_typ dataClose;

	FileOpen_typ sigOpen;
	FileReadEx_typ sigRead;
	FileClose_typ sigClose;

	unsigned long keyBytesLoaded;
	unsigned long keyLength;
	unsigned long dataOffset;
	unsigned long currentReadLength;
	unsigned long signatureTextLength;

	unsigned short pendingStatus;
	unsigned char cleanupStep;
	unsigned char state;
	unsigned char verifiedResult;
	unsigned char shaInitialized;
	unsigned char digestValid;

	unsigned char* keyBuffer;
	unsigned char* chunkBuffer;
	unsigned char* signatureText;
	unsigned char* signatureBinary;
	unsigned char* keyDer;

	size_t signatureTextCapacity;
	size_t signatureBinaryCapacity;
	size_t keyDerCapacity;

	unsigned long signatureBinaryLength;
	unsigned long keyDerLength;

	crypto_sha512_ctx shaCtx;
	unsigned char digest[64];
	unsigned char publicKey[32];
} TppVerifyFileContext;

typedef struct {
	struct TppVerifyFile* inst;
	TppVerifyFileContext context;
} TppVerifyFileSlot;

static TppVerifyFileSlot g_tppVerifySlots[TPPVERIFY_MAX_INSTANCES];

static void tppVerifyFreeBuffer(unsigned char** buffer, size_t length)
{
	if ((buffer != 0) && (*buffer != 0)) {
		if (length > 0U) {
			memset(*buffer, 0, length);
		}
		free(*buffer);
		*buffer = 0;
	}
}

static TppVerifyFileContext* tppVerifyFetchContext(struct TppVerifyFile* inst, plcbit create)
{
	unsigned int i;

	for (i = 0U; i < TPPVERIFY_MAX_INSTANCES; ++i) {
		if (g_tppVerifySlots[i].inst == inst) {
			return &g_tppVerifySlots[i].context;
		}
	}

	if (!create) {
		return 0;
	}

	for (i = 0U; i < TPPVERIFY_MAX_INSTANCES; ++i) {
		if (g_tppVerifySlots[i].inst == 0) {
			g_tppVerifySlots[i].inst = inst;
			memset(&g_tppVerifySlots[i].context, 0, sizeof(TppVerifyFileContext));
			return &g_tppVerifySlots[i].context;
		}
	}

	return 0;
}

static void tppVerifyReleaseContext(struct TppVerifyFile* inst)
{
	unsigned int i;

	for (i = 0U; i < TPPVERIFY_MAX_INSTANCES; ++i) {
		if (g_tppVerifySlots[i].inst == inst) {
			TppVerifyFileContext* ctx = &g_tppVerifySlots[i].context;

			tppVerifyFreeBuffer(&ctx->keyBuffer, ctx->keyLength);
			tppVerifyFreeBuffer(&ctx->signatureText, ctx->signatureTextCapacity);
			tppVerifyFreeBuffer(&ctx->signatureBinary, ctx->signatureBinaryCapacity);
			tppVerifyFreeBuffer(&ctx->keyDer, ctx->keyDerCapacity);

			if (ctx->chunkBuffer != 0) {
				memset(ctx->chunkBuffer, 0, TPPVERIFY_CHUNK_SIZE);
				free(ctx->chunkBuffer);
				ctx->chunkBuffer = 0;
			}

			memset(ctx, 0, sizeof(TppVerifyFileContext));
			g_tppVerifySlots[i].inst = 0;
			break;
		}
	}
}

static void tppVerifyResetInstance(struct TppVerifyFile* inst)
{
	inst->Verified = 0;
	inst->Busy = 0;
	inst->Done = 0;
	inst->Error = 0;
	inst->Status = TPPVERIFY_STATUS_OK;
}

static void tppVerifySetError(struct TppVerifyFile* inst, TppVerifyFileContext* ctx, unsigned short status)
{
	inst->Verified = 0;
	inst->Status = status;
	inst->Busy = 0;
	inst->Done = 0;
	inst->Error = 1;
	if (ctx != 0) {
		ctx->pendingStatus = status;
		ctx->cleanupStep = 0U;
		ctx->state = TPPVERIFY_STATE_ERROR_CLEANUP;
	}
}

static plcbit tppVerifyAllFilesClosed(const TppVerifyFileContext* ctx)
{
	if (ctx == 0) {
		return 1;
	}

	if (ctx->keyOpen.ident != 0U) {
		return 0;
	}
	if (ctx->dataOpen.ident != 0U) {
		return 0;
	}
	if (ctx->sigOpen.ident != 0U) {
		return 0;
	}
	return 1;
}

static void tppVerifyCleanupFiles(struct TppVerifyFile* inst, TppVerifyFileContext* ctx)
{
	if (ctx == 0) {
		inst->Busy = 0;
		inst->Done = 0;
		inst->Error = 1;
		if (inst->Status == TPPVERIFY_STATUS_OK) {
			inst->Status = TPPVERIFY_STATUS_NO_MEMORY;
		}
		inst->Verified = 0;
		return;
	}

	switch (ctx->cleanupStep) {
	case 0U:
		if (ctx->keyOpen.ident != 0U) {
			if (ctx->keyClose.enable == 0U) {
				ctx->keyClose.ident = ctx->keyOpen.ident;
				ctx->keyClose.enable = 1U;
			}
			FileClose(&ctx->keyClose);
			inst->Status = ctx->keyClose.status;
			if (ctx->keyClose.status == ERR_FUB_BUSY) {
				return;
			}
			ctx->keyClose.enable = 0U;
			if (ctx->keyClose.status == 0U) {
				ctx->keyOpen.ident = 0U;
			}
			++ctx->cleanupStep;
			return;
		}
		++ctx->cleanupStep;
		break;
	case 1U:
		if (ctx->dataOpen.ident != 0U) {
			if (ctx->dataClose.enable == 0U) {
				ctx->dataClose.ident = ctx->dataOpen.ident;
				ctx->dataClose.enable = 1U;
			}
			FileClose(&ctx->dataClose);
			inst->Status = ctx->dataClose.status;
			if (ctx->dataClose.status == ERR_FUB_BUSY) {
				return;
			}
			ctx->dataClose.enable = 0U;
			if (ctx->dataClose.status == 0U) {
				ctx->dataOpen.ident = 0U;
			}
			++ctx->cleanupStep;
			return;
		}
		++ctx->cleanupStep;
		break;
	case 2U:
		if (ctx->sigOpen.ident != 0U) {
			if (ctx->sigClose.enable == 0U) {
				ctx->sigClose.ident = ctx->sigOpen.ident;
				ctx->sigClose.enable = 1U;
			}
			FileClose(&ctx->sigClose);
			inst->Status = ctx->sigClose.status;
			if (ctx->sigClose.status == ERR_FUB_BUSY) {
				return;
			}
			ctx->sigClose.enable = 0U;
			if (ctx->sigClose.status == 0U) {
				ctx->sigOpen.ident = 0U;
			}
		}
		ctx->cleanupStep = 3U;
		break;
	default:
		ctx->state = TPPVERIFY_STATE_ERROR;
		break;
	}
}

_BUR_PUBLIC void TppVerifyFile(struct TppVerifyFile* inst)
{
	TppVerifyFileContext* ctx;

	if (inst == 0) {
		return;
	}

	ctx = tppVerifyFetchContext(inst, 0);

	if (!inst->Execute) {
		if (ctx == 0) {
			tppVerifyResetInstance(inst);
			return;
		}

		if ((ctx->state == TPPVERIFY_STATE_IDLE) || (ctx->state == TPPVERIFY_STATE_COMPLETE) || (ctx->state == TPPVERIFY_STATE_ERROR)) {
			if (tppVerifyAllFilesClosed(ctx)) {
				tppVerifyReleaseContext(inst);
				tppVerifyResetInstance(inst);
				return;
			}
		}

		if (ctx->state != TPPVERIFY_STATE_ERROR_CLEANUP) {
			ctx->pendingStatus = TPPVERIFY_STATUS_OK;
			ctx->cleanupStep = 0U;
			ctx->state = TPPVERIFY_STATE_ERROR_CLEANUP;
		}
	}

	if (ctx == 0) {
		ctx = tppVerifyFetchContext(inst, inst->Execute);
		if (ctx == 0) {
			if (inst->Execute) {
				inst->Busy = 0;
				inst->Done = 0;
				inst->Error = 1;
				inst->Status = TPPVERIFY_STATUS_NO_MEMORY;
				inst->Verified = 0;
			} else {
				tppVerifyResetInstance(inst);
			}
			return;
		}
		ctx->state = TPPVERIFY_STATE_IDLE;
	}

	switch (ctx->state) {
	case TPPVERIFY_STATE_IDLE:
		if (!inst->Execute) {
			inst->Busy = 0;
			inst->Done = 0;
			inst->Error = 0;
			inst->Status = TPPVERIFY_STATUS_OK;
			inst->Verified = 0;
			break;
		}
		inst->Busy = 1;
		inst->Done = 0;
		inst->Error = 0;
		inst->Status = TPPVERIFY_STATUS_OK;
		inst->Verified = 0;
		ctx->state = TPPVERIFY_STATE_VALIDATE;
		break;

	case TPPVERIFY_STATE_VALIDATE:
		if ((inst->FileName[0] == '\0') || (inst->SignatureFile[0] == '\0') || (inst->FileDevice[0] == '\0') || (inst->PublicKey[0] == '\0')) {
			tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_INVALID_INPUT);
			break;
		}
		ctx->state = TPPVERIFY_STATE_PREPARE_CONTEXT;
		break;

	case TPPVERIFY_STATE_PREPARE_CONTEXT: {
		unsigned long previousKeyLength = ctx->keyLength;
		size_t previousKeyDerCapacity = ctx->keyDerCapacity;
		size_t previousSignatureTextCapacity = ctx->signatureTextCapacity;
		size_t previousSignatureBinaryCapacity = ctx->signatureBinaryCapacity;

		if (ctx->chunkBuffer == 0) {
			ctx->chunkBuffer = (unsigned char*)malloc(TPPVERIFY_CHUNK_SIZE);
			if (ctx->chunkBuffer == 0) {
				tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_NO_MEMORY);
				break;
			}
		}

		ctx->keyBytesLoaded = 0U;
		ctx->keyLength = 0U;
		ctx->dataOffset = 0U;
		ctx->currentReadLength = 0U;
		ctx->signatureTextLength = 0U;
		ctx->signatureBinaryLength = 0U;
		ctx->pendingStatus = TPPVERIFY_STATUS_OK;
		ctx->cleanupStep = 0U;
		ctx->verifiedResult = 0U;
		ctx->digestValid = 0U;

		if (ctx->keyBuffer != 0) {
			tppVerifyFreeBuffer(&ctx->keyBuffer, previousKeyLength);
		}
		if (ctx->keyDer != 0) {
			tppVerifyFreeBuffer(&ctx->keyDer, previousKeyDerCapacity);
		}
		if (ctx->signatureText != 0) {
			tppVerifyFreeBuffer(&ctx->signatureText, previousSignatureTextCapacity);
		}
		if (ctx->signatureBinary != 0) {
			tppVerifyFreeBuffer(&ctx->signatureBinary, previousSignatureBinaryCapacity);
		}

		ctx->keyDerCapacity = 0U;
		ctx->keyDerLength = 0U;
		ctx->signatureTextCapacity = 0U;
		ctx->signatureBinaryCapacity = 0U;

		ctx->shaInitialized = 0U;
		memset(&ctx->shaCtx, 0, sizeof(ctx->shaCtx));
		memset(ctx->digest, 0, sizeof(ctx->digest));
		memset(ctx->publicKey, 0, sizeof(ctx->publicKey));

		memset(&ctx->keyOpen, 0, sizeof(FileOpen_typ));
		memset(&ctx->keyRead, 0, sizeof(FileReadEx_typ));
		memset(&ctx->keyClose, 0, sizeof(FileClose_typ));
		memset(&ctx->dataOpen, 0, sizeof(FileOpen_typ));
		memset(&ctx->dataRead, 0, sizeof(FileReadEx_typ));
		memset(&ctx->dataClose, 0, sizeof(FileClose_typ));
		memset(&ctx->sigOpen, 0, sizeof(FileOpen_typ));
		memset(&ctx->sigRead, 0, sizeof(FileReadEx_typ));
		memset(&ctx->sigClose, 0, sizeof(FileClose_typ));

		inst->Verified = 0;

		ctx->state = TPPVERIFY_STATE_OPEN_KEY;
		break;
	}

	case TPPVERIFY_STATE_OPEN_KEY:
		if (ctx->keyOpen.enable == 0U) {
			ctx->keyOpen.pDevice = (unsigned long)inst->FileDevice;
			ctx->keyOpen.pFile = (unsigned long)inst->PublicKey;
			ctx->keyOpen.mode = fiREAD_ONLY;
			ctx->keyOpen.enable = 1U;
		}

		FileOpen(&ctx->keyOpen);
		inst->Status = ctx->keyOpen.status;

		if (ctx->keyOpen.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->keyOpen.enable = 0U;

		if (ctx->keyOpen.status != 0U) {
			tppVerifySetError(inst, ctx, ctx->keyOpen.status);
			break;
		}

		ctx->keyLength = ctx->keyOpen.filelen;
		if (ctx->keyLength == 0U) {
			tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_INVALID_INPUT);
			break;
		}

		ctx->state = TPPVERIFY_STATE_READ_KEY;
		break;

	case TPPVERIFY_STATE_READ_KEY:
		if (ctx->keyBuffer == 0) {
			size_t allocLength = (size_t)ctx->keyLength + 1U;
			ctx->keyBuffer = (unsigned char*)malloc(allocLength);
			if (ctx->keyBuffer == 0) {
				tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_NO_MEMORY);
				break;
			}
			memset(ctx->keyBuffer, 0, allocLength);
		}

		if (ctx->keyBytesLoaded >= ctx->keyLength) {
			ctx->state = TPPVERIFY_STATE_CLOSE_KEY;
			break;
		}

		if (ctx->keyRead.enable == 0U) {
			unsigned long remaining = ctx->keyLength - ctx->keyBytesLoaded;
			ctx->keyRead.ident = ctx->keyOpen.ident;
			ctx->keyRead.offset = ctx->keyBytesLoaded;
			ctx->keyRead.pDest = (unsigned long)(ctx->keyBuffer + ctx->keyBytesLoaded);
			ctx->keyRead.len = remaining;
			ctx->keyRead.enable = 1U;
		}

		FileReadEx(&ctx->keyRead);
		inst->Status = ctx->keyRead.status;

		if (ctx->keyRead.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->keyRead.enable = 0U;

		if (ctx->keyRead.status != 0U) {
			tppVerifySetError(inst, ctx, ctx->keyRead.status);
			break;
		}

		ctx->keyBytesLoaded += ctx->keyRead.bytesread;

		if (ctx->keyBytesLoaded >= ctx->keyLength) {
			ctx->keyBuffer[ctx->keyLength] = 0U;
			ctx->state = TPPVERIFY_STATE_CLOSE_KEY;
		}
		break;

	case TPPVERIFY_STATE_CLOSE_KEY:
		if (ctx->keyClose.enable == 0U) {
			ctx->keyClose.ident = ctx->keyOpen.ident;
			ctx->keyClose.enable = 1U;
		}

		FileClose(&ctx->keyClose);
		inst->Status = ctx->keyClose.status;

		if (ctx->keyClose.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->keyClose.enable = 0U;

		if (ctx->keyClose.status != 0U) {
			tppVerifySetError(inst, ctx, ctx->keyClose.status);
			break;
		}

		ctx->keyOpen.ident = 0U;
		ctx->state = TPPVERIFY_STATE_INIT_VERIFIER;
		break;

	case TPPVERIFY_STATE_INIT_VERIFIER:
		if (ctx->keyBuffer == 0) {
			tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_NO_MEMORY);
			break;
		}

		if ((ctx->keyDer == 0) || (ctx->keyDerLength == 0U)) {
			unsigned char* derBuffer = 0;
			size_t derLength = 0U;
			unsigned short status = tppCryptoDecodePemBlock(ctx->keyBuffer, ctx->keyBytesLoaded, "-----BEGIN PUBLIC KEY-----", "-----END PUBLIC KEY-----", &derBuffer, &derLength);
			if (status == TPP_CRYPTO_STATUS_NO_MEMORY) {
				tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_NO_MEMORY);
				break;
			}
			if (status != TPP_CRYPTO_STATUS_OK) {
				tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_CRYPTO_DECODE);
				break;
			}
			tppVerifyFreeBuffer(&ctx->keyDer, ctx->keyDerCapacity);
			ctx->keyDer = derBuffer;
			ctx->keyDerCapacity = derLength;
			ctx->keyDerLength = (unsigned long)derLength;
			tppVerifyFreeBuffer(&ctx->keyBuffer, ctx->keyLength);
			ctx->keyLength = 0U;
			ctx->keyBytesLoaded = 0U;
		}

		if ((ctx->keyDer == 0) || (ctx->keyDerLength == 0U)) {
			tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_CRYPTO_DECODE);
			break;
		}

		if (tppCryptoParseSpkiEd25519(ctx->keyDer, ctx->keyDerLength, ctx->publicKey) != TPP_CRYPTO_STATUS_OK) {
			tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_CRYPTO_KEY);
			break;
		}

		tppVerifyFreeBuffer(&ctx->keyDer, ctx->keyDerCapacity);
		ctx->keyDerCapacity = 0U;
		ctx->keyDerLength = 0U;

		crypto_sha512_init(&ctx->shaCtx);
		ctx->shaInitialized = 1U;

		ctx->state = TPPVERIFY_STATE_OPEN_DATA;
		break;

	case TPPVERIFY_STATE_OPEN_DATA:
		if (ctx->dataOpen.enable == 0U) {
			ctx->dataOpen.pDevice = (unsigned long)inst->FileDevice;
			ctx->dataOpen.pFile = (unsigned long)inst->FileName;
			ctx->dataOpen.mode = fiREAD_ONLY;
			ctx->dataOpen.enable = 1U;
		}

		FileOpen(&ctx->dataOpen);
		inst->Status = ctx->dataOpen.status;

		if (ctx->dataOpen.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->dataOpen.enable = 0U;

		if (ctx->dataOpen.status != 0U) {
			tppVerifySetError(inst, ctx, ctx->dataOpen.status);
			break;
		}

		ctx->dataOffset = 0U;
		ctx->state = TPPVERIFY_STATE_READ_DATA;
		break;

	case TPPVERIFY_STATE_READ_DATA:
		if (ctx->chunkBuffer == 0) {
			tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_NO_MEMORY);
			break;
		}

		if (ctx->dataRead.enable == 0U) {
			unsigned long remaining;

			if (ctx->dataOpen.filelen > ctx->dataOffset) {
				remaining = ctx->dataOpen.filelen - ctx->dataOffset;
			} else {
				remaining = 0U;
			}

			if (remaining == 0U) {
				ctx->state = TPPVERIFY_STATE_CLOSE_DATA;
				break;
			}

			ctx->currentReadLength = (remaining > TPPVERIFY_CHUNK_SIZE) ? TPPVERIFY_CHUNK_SIZE : remaining;
			ctx->dataRead.ident = ctx->dataOpen.ident;
			ctx->dataRead.offset = ctx->dataOffset;
			ctx->dataRead.pDest = (unsigned long)ctx->chunkBuffer;
			ctx->dataRead.len = ctx->currentReadLength;
			ctx->dataRead.enable = 1U;
		}

		FileReadEx(&ctx->dataRead);
		inst->Status = ctx->dataRead.status;

		if (ctx->dataRead.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->dataRead.enable = 0U;

		if (ctx->dataRead.status != 0U) {
			tppVerifySetError(inst, ctx, ctx->dataRead.status);
			break;
		}

		if (ctx->dataRead.bytesread > 0U) {
			if (ctx->shaInitialized == 0U) {
				tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_CRYPTO_SIGNATURE);
				break;
			}
			crypto_sha512_update(&ctx->shaCtx, ctx->chunkBuffer, (size_t)ctx->dataRead.bytesread);
			ctx->dataOffset += ctx->dataRead.bytesread;
		}

		if ((ctx->dataRead.bytesread < ctx->currentReadLength) || (ctx->dataOffset >= ctx->dataOpen.filelen)) {
			ctx->state = TPPVERIFY_STATE_CLOSE_DATA;
		}
		break;

	case TPPVERIFY_STATE_CLOSE_DATA:
		if (ctx->dataOpen.ident == 0U) {
			ctx->state = TPPVERIFY_STATE_FINALIZE_DIGEST;
			break;
		}

		if (ctx->dataClose.enable == 0U) {
			ctx->dataClose.ident = ctx->dataOpen.ident;
			ctx->dataClose.enable = 1U;
		}

		FileClose(&ctx->dataClose);
		inst->Status = ctx->dataClose.status;

		if (ctx->dataClose.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->dataClose.enable = 0U;

		if (ctx->dataClose.status != 0U) {
			tppVerifySetError(inst, ctx, ctx->dataClose.status);
			break;
		}

		ctx->dataOpen.ident = 0U;
		ctx->state = TPPVERIFY_STATE_FINALIZE_DIGEST;
		break;

	case TPPVERIFY_STATE_FINALIZE_DIGEST:
		if (ctx->shaInitialized == 0U) {
			tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_CRYPTO_SIGNATURE);
			break;
		}

		crypto_sha512_final(&ctx->shaCtx, ctx->digest);
		ctx->shaInitialized = 0U;
		ctx->digestValid = 1U;

		ctx->state = TPPVERIFY_STATE_OPEN_SIGNATURE;
		break;

	case TPPVERIFY_STATE_OPEN_SIGNATURE:
		if (ctx->sigOpen.enable == 0U) {
			ctx->sigOpen.pDevice = (unsigned long)inst->FileDevice;
			ctx->sigOpen.pFile = (unsigned long)inst->SignatureFile;
			ctx->sigOpen.mode = fiREAD_ONLY;
			ctx->sigOpen.enable = 1U;
		}

		FileOpen(&ctx->sigOpen);
		inst->Status = ctx->sigOpen.status;

		if (ctx->sigOpen.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->sigOpen.enable = 0U;

		if (ctx->sigOpen.status != 0U) {
			tppVerifySetError(inst, ctx, ctx->sigOpen.status);
			break;
		}

		if (ctx->sigOpen.filelen == 0U) {
			tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_INVALID_INPUT);
			break;
		}

		ctx->signatureTextLength = 0U;
		ctx->state = TPPVERIFY_STATE_READ_SIGNATURE;
		break;

	case TPPVERIFY_STATE_READ_SIGNATURE:
		if (ctx->signatureText == 0) {
			size_t allocLength = (size_t)ctx->sigOpen.filelen + 1U;
			ctx->signatureText = (unsigned char*)malloc(allocLength);
			if (ctx->signatureText == 0) {
				tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_NO_MEMORY);
				break;
			}
			memset(ctx->signatureText, 0, allocLength);
			ctx->signatureTextCapacity = allocLength;
		}

		if (ctx->signatureTextLength >= ctx->sigOpen.filelen) {
			ctx->state = TPPVERIFY_STATE_CLOSE_SIGNATURE;
			break;
		}

		if (ctx->sigRead.enable == 0U) {
			unsigned long remaining = ctx->sigOpen.filelen - ctx->signatureTextLength;
			ctx->sigRead.ident = ctx->sigOpen.ident;
			ctx->sigRead.offset = ctx->signatureTextLength;
			ctx->sigRead.pDest = (unsigned long)(ctx->signatureText + ctx->signatureTextLength);
			ctx->sigRead.len = remaining;
			ctx->sigRead.enable = 1U;
		}

		FileReadEx(&ctx->sigRead);
		inst->Status = ctx->sigRead.status;

		if (ctx->sigRead.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->sigRead.enable = 0U;

		if (ctx->sigRead.status != 0U) {
			tppVerifySetError(inst, ctx, ctx->sigRead.status);
			break;
		}

		ctx->signatureTextLength += ctx->sigRead.bytesread;

		if (ctx->signatureTextLength >= ctx->sigOpen.filelen) {
			ctx->state = TPPVERIFY_STATE_CLOSE_SIGNATURE;
		}
		break;

	case TPPVERIFY_STATE_CLOSE_SIGNATURE:
		if (ctx->sigClose.enable == 0U) {
			ctx->sigClose.ident = ctx->sigOpen.ident;
			ctx->sigClose.enable = 1U;
		}

		FileClose(&ctx->sigClose);
		inst->Status = ctx->sigClose.status;

		if (ctx->sigClose.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->sigClose.enable = 0U;

		if (ctx->sigClose.status != 0U) {
			tppVerifySetError(inst, ctx, ctx->sigClose.status);
			break;
		}

		ctx->sigOpen.ident = 0U;
		ctx->state = TPPVERIFY_STATE_DECODE_SIGNATURE;
		break;

	case TPPVERIFY_STATE_DECODE_SIGNATURE:
		if ((ctx->signatureText == 0) || (ctx->signatureTextLength == 0U)) {
			tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_INVALID_INPUT);
			break;
		}

		{
			unsigned char* decoded = 0;
			size_t decodedLength = 0U;
			unsigned short status = tppCryptoBase64Decode(ctx->signatureText, ctx->signatureTextLength, &decoded, &decodedLength);
			if (status == TPP_CRYPTO_STATUS_NO_MEMORY) {
				tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_NO_MEMORY);
				break;
			}
			if (status != TPP_CRYPTO_STATUS_OK) {
				tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_CRYPTO_DECODE);
				break;
			}

			tppVerifyFreeBuffer(&ctx->signatureBinary, ctx->signatureBinaryCapacity);
			ctx->signatureBinary = decoded;
			ctx->signatureBinaryCapacity = decodedLength;
			ctx->signatureBinaryLength = (unsigned long)decodedLength;

			if (ctx->signatureBinaryLength != 64U) {
				tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_CRYPTO_SIGNATURE);
				break;
			}
		}

		if (ctx->signatureText != 0) {
			tppVerifyFreeBuffer(&ctx->signatureText, ctx->signatureTextCapacity);
			ctx->signatureTextCapacity = 0U;
			ctx->signatureTextLength = 0U;
		}

		ctx->state = TPPVERIFY_STATE_VERIFY_SIGNATURE;
		break;

	case TPPVERIFY_STATE_VERIFY_SIGNATURE: {
		int result;
		if ((ctx->signatureBinary == 0) || (ctx->signatureBinaryLength != 64U) || (ctx->digestValid == 0U)) {
			tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_CRYPTO_SIGNATURE);
			break;
		}

		result = crypto_ed25519_check(ctx->signatureBinary, ctx->publicKey, ctx->digest, sizeof(ctx->digest));
		ctx->verifiedResult = (unsigned char)((result == 0) ? 1U : 0U);
		inst->Verified = ctx->verifiedResult;
		inst->Busy = 0;
		inst->Done = 1;
		inst->Error = 0;
		inst->Status = TPPVERIFY_STATUS_OK;

		memset(ctx->digest, 0, sizeof(ctx->digest));
		ctx->digestValid = 0U;
		memset(ctx->publicKey, 0, sizeof(ctx->publicKey));
		tppVerifyFreeBuffer(&ctx->signatureBinary, ctx->signatureBinaryCapacity);
		ctx->signatureBinaryCapacity = 0U;
		ctx->signatureBinaryLength = 0U;

		ctx->state = TPPVERIFY_STATE_COMPLETE;
		break;
	}

	case TPPVERIFY_STATE_COMPLETE:
		inst->Busy = 0;
		inst->Done = 1;
		inst->Error = 0;
		inst->Status = TPPVERIFY_STATUS_OK;
		inst->Verified = ctx->verifiedResult;
		break;

	case TPPVERIFY_STATE_ERROR_CLEANUP:
		tppVerifyCleanupFiles(inst, ctx);
		break;

	case TPPVERIFY_STATE_ERROR:
		inst->Busy = 0;
		inst->Done = 0;
		inst->Verified = 0;
		if (ctx->pendingStatus != TPPVERIFY_STATUS_OK) {
			inst->Error = 1;
			inst->Status = ctx->pendingStatus;
		} else {
			inst->Error = 0;
			inst->Status = TPPVERIFY_STATUS_OK;
		}
		break;

	default:
		tppVerifySetError(inst, ctx, TPPVERIFY_STATUS_INVALID_INPUT);
		break;
	}
}