#include <TppSign.h>
#include <stdlib.h>
#include <string.h>

#include "monocypher-4.0.2/src/monocypher.h"
#include "monocypher-4.0.2/src/optional/monocypher-ed25519.h"
#include "TppCryptoHelpers.h"
#define TPPSIGN_MAX_INSTANCES 8U
#define TPPSIGN_CHUNK_SIZE (500UL * 1024UL)

#define TPPSIGN_STATUS_OK 0U
#define TPPSIGN_STATUS_INVALID_INPUT 0x7100U
#define TPPSIGN_STATUS_NO_MEMORY 0x7101U
#define TPPSIGN_STATUS_CRYPTO_BASE 0xE000U
#define TPPSIGN_STATUS_CRYPTO_DECODE (TPPSIGN_STATUS_CRYPTO_BASE | 0x0001U)
#define TPPSIGN_STATUS_CRYPTO_KEY (TPPSIGN_STATUS_CRYPTO_BASE | 0x0002U)
#define TPPSIGN_STATUS_CRYPTO_SIGN (TPPSIGN_STATUS_CRYPTO_BASE | 0x0003U)

#define TPPSIGN_STATE_IDLE 0U
#define TPPSIGN_STATE_VALIDATE 1U
#define TPPSIGN_STATE_PREPARE_CONTEXT 2U
#define TPPSIGN_STATE_OPEN_KEY 3U
#define TPPSIGN_STATE_READ_KEY 4U
#define TPPSIGN_STATE_CLOSE_KEY 5U
#define TPPSIGN_STATE_INIT_SIGNER 6U
#define TPPSIGN_STATE_OPEN_DATA 7U
#define TPPSIGN_STATE_READ_DATA 8U
#define TPPSIGN_STATE_CLOSE_DATA 9U
#define TPPSIGN_STATE_FINALIZE_SIGNATURE 10U
#define TPPSIGN_STATE_PREPARE_SIGNATURE_FILE 11U
#define TPPSIGN_STATE_CREATE_SIGNATURE_FILE 12U
#define TPPSIGN_STATE_WRITE_SIGNATURE 13U
#define TPPSIGN_STATE_CLOSE_SIGNATURE 14U
#define TPPSIGN_STATE_COMPLETE 15U
#define TPPSIGN_STATE_ERROR_CLEANUP 240U
#define TPPSIGN_STATE_ERROR 241U

typedef struct {
	FileOpen_typ keyOpen;
	FileReadEx_typ keyRead;
	FileClose_typ keyClose;

	FileOpen_typ dataOpen;
	FileReadEx_typ dataRead;
	FileClose_typ dataClose;

	FileDelete_typ sigDelete;
	FileCreate_typ sigCreate;
	FileWrite_typ sigWrite;
	FileClose_typ sigClose;

	unsigned long keyBytesLoaded;
	unsigned long keyLength;
	unsigned long dataOffset;
	unsigned long currentReadLength;
	unsigned long signatureLength;
	unsigned long signatureBase64Length;
	unsigned long keyDerLength;

	unsigned short pendingStatus;
	unsigned char cleanupStep;
	unsigned char state;
	unsigned char shaInitialized;

	unsigned char* keyBuffer;
	unsigned char* chunkBuffer;
	unsigned char* signatureBuffer;
	unsigned char* signatureBase64;
	unsigned char* keyDer;

	size_t signatureBufferCapacity;
	size_t signatureBase64Capacity;
	size_t keyDerCapacity;

	crypto_sha512_ctx shaCtx;
	unsigned char privateKeySeed[32];
	unsigned char privateKeyExpanded[64];
	unsigned char publicKey[32];
} TppSignFileContext;

typedef struct {
	struct TppSignFile* inst;
	TppSignFileContext context;
} TppSignFileSlot;

static TppSignFileSlot g_tppSignSlots[TPPSIGN_MAX_INSTANCES];

static void tppSignFreeBuffer(unsigned char** buffer, size_t length)
{
	if ((buffer != 0) && (*buffer != 0)) {
		if (length > 0U) {
			memset(*buffer, 0, length);
		}
		free(*buffer);
		*buffer = 0;
	}
}

static TppSignFileContext* tppSignFetchContext(struct TppSignFile* inst, plcbit create)
{
	unsigned int i;

	for (i = 0U; i < TPPSIGN_MAX_INSTANCES; ++i) {
		if (g_tppSignSlots[i].inst == inst) {
			return &g_tppSignSlots[i].context;
		}
	}

	if (!create) {
		return 0;
	}

	for (i = 0U; i < TPPSIGN_MAX_INSTANCES; ++i) {
		if (g_tppSignSlots[i].inst == 0) {
			g_tppSignSlots[i].inst = inst;
			memset(&g_tppSignSlots[i].context, 0, sizeof(TppSignFileContext));
			return &g_tppSignSlots[i].context;
		}
	}

	return 0;
}

static void tppSignReleaseContext(struct TppSignFile* inst)
{
	unsigned int i;

	for (i = 0U; i < TPPSIGN_MAX_INSTANCES; ++i) {
		if (g_tppSignSlots[i].inst == inst) {
			TppSignFileContext* ctx = &g_tppSignSlots[i].context;

			tppSignFreeBuffer(&ctx->keyBuffer, ctx->keyLength);
			tppSignFreeBuffer(&ctx->signatureBuffer, ctx->signatureBufferCapacity);
			tppSignFreeBuffer(&ctx->signatureBase64, ctx->signatureBase64Capacity);
			tppSignFreeBuffer(&ctx->keyDer, ctx->keyDerCapacity);

			if (ctx->chunkBuffer != 0) {
				memset(ctx->chunkBuffer, 0, TPPSIGN_CHUNK_SIZE);
				free(ctx->chunkBuffer);
				ctx->chunkBuffer = 0;
			}

			memset(ctx, 0, sizeof(TppSignFileContext));
			g_tppSignSlots[i].inst = 0;
			break;
		}
	}
}

static void tppSignResetInstance(struct TppSignFile* inst)
{
	inst->Busy = 0;
	inst->Done = 0;
	inst->Error = 0;
	inst->Status = TPPSIGN_STATUS_OK;
}

static void tppSignSetError(struct TppSignFile* inst, TppSignFileContext* ctx, unsigned short status)
{
	inst->Busy = 0;
	inst->Done = 0;
	inst->Error = 1;
	inst->Status = status;

	if (ctx != 0) {
		ctx->pendingStatus = status;
		ctx->cleanupStep = 0U;
		ctx->state = TPPSIGN_STATE_ERROR_CLEANUP;
	}
}

static plcbit tppSignAllFilesClosed(const TppSignFileContext* ctx)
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

	if (ctx->sigCreate.ident != 0U) {
		return 0;
	}

	return 1;
}

static void tppSignCleanupFiles(struct TppSignFile* inst, TppSignFileContext* ctx)
{
	if (ctx == 0) {
		inst->Busy = 0;
		inst->Done = 0;
		inst->Error = 1;
		if (inst->Status == TPPSIGN_STATUS_OK) {
			inst->Status = TPPSIGN_STATUS_NO_MEMORY;
		}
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
				++ctx->cleanupStep;
				return;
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
				++ctx->cleanupStep;
				return;
			}
			++ctx->cleanupStep;
			return;
		}
		++ctx->cleanupStep;
		break;
	case 2U:
		if (ctx->sigCreate.ident != 0U) {
			if (ctx->sigClose.enable == 0U) {
				ctx->sigClose.ident = ctx->sigCreate.ident;
				ctx->sigClose.enable = 1U;
			}
			FileClose(&ctx->sigClose);
			inst->Status = ctx->sigClose.status;
			if (ctx->sigClose.status == ERR_FUB_BUSY) {
				return;
			}
			ctx->sigClose.enable = 0U;
			if (ctx->sigClose.status == 0U) {
				ctx->sigCreate.ident = 0U;
			}
		}
		ctx->cleanupStep = 3U;
		break;
	default:
		ctx->state = TPPSIGN_STATE_ERROR;
		break;
	}
}

_BUR_PUBLIC void TppSignFile(struct TppSignFile* inst)
{
	TppSignFileContext* ctx;

	if (inst == 0) {
		return;
	}

	ctx = tppSignFetchContext(inst, 0);

	if (!inst->Execute) {
		if (ctx == 0) {
			tppSignResetInstance(inst);
			return;
		}

		if ((ctx->state == TPPSIGN_STATE_IDLE) || (ctx->state == TPPSIGN_STATE_COMPLETE) || (ctx->state == TPPSIGN_STATE_ERROR)) {
			if (tppSignAllFilesClosed(ctx)) {
				tppSignReleaseContext(inst);
				tppSignResetInstance(inst);
				return;
			}
		}

		if (ctx->state != TPPSIGN_STATE_ERROR_CLEANUP) {
			ctx->pendingStatus = TPPSIGN_STATUS_OK;
			ctx->cleanupStep = 0U;
			ctx->state = TPPSIGN_STATE_ERROR_CLEANUP;
		}
	}

	if (ctx == 0) {
		ctx = tppSignFetchContext(inst, inst->Execute);
		if (ctx == 0) {
			if (inst->Execute) {
				inst->Busy = 0;
				inst->Done = 0;
				inst->Error = 1;
				inst->Status = TPPSIGN_STATUS_NO_MEMORY;
			}
			else {
				tppSignResetInstance(inst);
			}
			return;
		}
		ctx->state = TPPSIGN_STATE_IDLE;
	}

	switch (ctx->state) {
		case TPPSIGN_STATE_IDLE:
			if (!inst->Execute) {
				inst->Busy = 0;
				inst->Done = 0;
				inst->Error = 0;
				inst->Status = TPPSIGN_STATUS_OK;
				break;
			}
			inst->Busy = 1;
			inst->Done = 0;
			inst->Error = 0;
			inst->Status = TPPSIGN_STATUS_OK;
			ctx->state = TPPSIGN_STATE_VALIDATE;
			break;

		case TPPSIGN_STATE_VALIDATE:
			if ((inst->FileName[0] == '\0') || (inst->SignatureFile[0] == '\0') || (inst->FileDevice[0] == '\0') || (inst->PrivateKey[0] == '\0')) {
				tppSignSetError(inst, ctx, TPPSIGN_STATUS_INVALID_INPUT);
				break;
			}
			ctx->state = TPPSIGN_STATE_PREPARE_CONTEXT;
			break;

		case TPPSIGN_STATE_PREPARE_CONTEXT: {
			unsigned long previousKeyLength = ctx->keyLength;
			size_t previousKeyDerCapacity = ctx->keyDerCapacity;
			if (ctx->chunkBuffer == 0) {
				ctx->chunkBuffer = (unsigned char*)malloc(TPPSIGN_CHUNK_SIZE);
				if (ctx->chunkBuffer == 0) {
					tppSignSetError(inst, ctx, TPPSIGN_STATUS_NO_MEMORY);
					break;
				}
			}

			ctx->keyBytesLoaded = 0U;
			ctx->dataOffset = 0U;
			ctx->currentReadLength = 0U;
			ctx->signatureLength = 0U;
			ctx->signatureBase64Length = 0U;
			ctx->pendingStatus = TPPSIGN_STATUS_OK;
			ctx->cleanupStep = 0U;

			if (ctx->keyBuffer != 0) {
				tppSignFreeBuffer(&ctx->keyBuffer, previousKeyLength);
			}
			ctx->keyLength = 0U;

			if (ctx->keyDer != 0) {
				tppSignFreeBuffer(&ctx->keyDer, previousKeyDerCapacity);
			}
			ctx->keyDerCapacity = 0U;
			ctx->keyDerLength = 0U;
			ctx->shaInitialized = 0U;
			memset(&ctx->shaCtx, 0, sizeof(ctx->shaCtx));
			memset(ctx->privateKeySeed, 0, sizeof(ctx->privateKeySeed));
			memset(ctx->privateKeyExpanded, 0, sizeof(ctx->privateKeyExpanded));
			memset(ctx->publicKey, 0, sizeof(ctx->publicKey));

			memset(&ctx->keyOpen, 0, sizeof(FileOpen_typ));
			memset(&ctx->keyRead, 0, sizeof(FileReadEx_typ));
			memset(&ctx->keyClose, 0, sizeof(FileClose_typ));
			memset(&ctx->dataOpen, 0, sizeof(FileOpen_typ));
			memset(&ctx->dataRead, 0, sizeof(FileReadEx_typ));
			memset(&ctx->dataClose, 0, sizeof(FileClose_typ));
			memset(&ctx->sigDelete, 0, sizeof(FileDelete_typ));
			memset(&ctx->sigCreate, 0, sizeof(FileCreate_typ));
			memset(&ctx->sigWrite, 0, sizeof(FileWrite_typ));
			memset(&ctx->sigClose, 0, sizeof(FileClose_typ));

			ctx->state = TPPSIGN_STATE_OPEN_KEY;
			break;
		}

		case TPPSIGN_STATE_OPEN_KEY:
			if (ctx->keyOpen.enable == 0U) {
				ctx->keyOpen.pDevice = (unsigned long)inst->FileDevice;
				ctx->keyOpen.pFile = (unsigned long)inst->PrivateKey;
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
				tppSignSetError(inst, ctx, ctx->keyOpen.status);
				break;
			}

			ctx->keyLength = ctx->keyOpen.filelen;
			if (ctx->keyLength == 0U) {
				tppSignSetError(inst, ctx, TPPSIGN_STATUS_INVALID_INPUT);
				break;
			}

			ctx->state = TPPSIGN_STATE_READ_KEY;
			break;

		case TPPSIGN_STATE_READ_KEY:
			if (ctx->keyBuffer == 0) {
				size_t allocLength = (size_t)ctx->keyLength + 1U;
				ctx->keyBuffer = (unsigned char*)malloc(allocLength);
				if (ctx->keyBuffer == 0) {
					tppSignSetError(inst, ctx, TPPSIGN_STATUS_NO_MEMORY);
					break;
				}
				memset(ctx->keyBuffer, 0, allocLength);
			}

			if (ctx->keyBytesLoaded >= ctx->keyLength) {
				ctx->state = TPPSIGN_STATE_CLOSE_KEY;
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
				tppSignSetError(inst, ctx, ctx->keyRead.status);
				break;
			}

			ctx->keyBytesLoaded += ctx->keyRead.bytesread;

			if (ctx->keyBytesLoaded >= ctx->keyLength) {
				ctx->keyBuffer[ctx->keyLength] = 0U;
				ctx->state = TPPSIGN_STATE_CLOSE_KEY;
			}
			break;

		case TPPSIGN_STATE_CLOSE_KEY:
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
				tppSignSetError(inst, ctx, ctx->keyClose.status);
				break;
			}

			ctx->keyOpen.ident = 0U;
			ctx->state = TPPSIGN_STATE_INIT_SIGNER;
			break;

		case TPPSIGN_STATE_INIT_SIGNER:
			if (ctx->keyBuffer == 0) {
				tppSignSetError(inst, ctx, TPPSIGN_STATUS_NO_MEMORY);
				break;
			}

			if ((ctx->keyDer == 0) || (ctx->keyDerLength == 0U)) {
				unsigned char* derBuffer = 0;
				size_t derLength = 0U;
				unsigned short status = tppCryptoDecodePemBlock(ctx->keyBuffer, ctx->keyBytesLoaded, "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----", &derBuffer, &derLength);
				if (status == TPP_CRYPTO_STATUS_NO_MEMORY) {
					tppSignSetError(inst, ctx, TPPSIGN_STATUS_NO_MEMORY);
					break;
				}
				if (status != TPP_CRYPTO_STATUS_OK) {
					tppSignSetError(inst, ctx, TPPSIGN_STATUS_CRYPTO_DECODE);
					break;
				}
				tppSignFreeBuffer(&ctx->keyDer, ctx->keyDerCapacity);
				ctx->keyDer = derBuffer;
				ctx->keyDerCapacity = derLength;
				ctx->keyDerLength = (unsigned long)derLength;
				tppSignFreeBuffer(&ctx->keyBuffer, ctx->keyLength);
				ctx->keyLength = 0U;
				ctx->keyBytesLoaded = 0U;
			}

			if ((ctx->keyDer == 0) || (ctx->keyDerLength == 0U)) {
				tppSignSetError(inst, ctx, TPPSIGN_STATUS_CRYPTO_DECODE);
				break;
			}

			{
				unsigned short status = tppCryptoParsePkcs8Ed25519(ctx->keyDer, ctx->keyDerLength, ctx->privateKeySeed);
				if (status != TPP_CRYPTO_STATUS_OK) {
					tppSignSetError(inst, ctx, TPPSIGN_STATUS_CRYPTO_KEY);
					break;
				}
			}

			tppSignFreeBuffer(&ctx->keyDer, ctx->keyDerCapacity);
			ctx->keyDerCapacity = 0U;
			ctx->keyDerLength = 0U;

			crypto_ed25519_key_pair(ctx->privateKeyExpanded, ctx->publicKey, ctx->privateKeySeed);
			memset(ctx->privateKeySeed, 0, sizeof(ctx->privateKeySeed));

			crypto_sha512_init(&ctx->shaCtx);
			ctx->shaInitialized = 1U;

			ctx->state = TPPSIGN_STATE_OPEN_DATA;
			break;

		case TPPSIGN_STATE_OPEN_DATA:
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
				tppSignSetError(inst, ctx, ctx->dataOpen.status);
				break;
			}

			ctx->dataOffset = 0U;
			ctx->state = TPPSIGN_STATE_READ_DATA;
			break;

		case TPPSIGN_STATE_READ_DATA:
			if (ctx->chunkBuffer == 0) {
				tppSignSetError(inst, ctx, TPPSIGN_STATUS_NO_MEMORY);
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
					ctx->state = TPPSIGN_STATE_CLOSE_DATA;
					break;
				}

				ctx->currentReadLength = (remaining > TPPSIGN_CHUNK_SIZE) ? TPPSIGN_CHUNK_SIZE : remaining;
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
				tppSignSetError(inst, ctx, ctx->dataRead.status);
				break;
			}

			if (ctx->dataRead.bytesread > 0U) {
				if (ctx->shaInitialized == 0U) {
					tppSignSetError(inst, ctx, TPPSIGN_STATUS_CRYPTO_SIGN);
					break;
				}
				crypto_sha512_update(&ctx->shaCtx, ctx->chunkBuffer, (size_t)ctx->dataRead.bytesread);
				ctx->dataOffset += ctx->dataRead.bytesread;
			}

			if ((ctx->dataRead.bytesread < ctx->currentReadLength) || (ctx->dataOffset >= ctx->dataOpen.filelen)) {
				ctx->state = TPPSIGN_STATE_CLOSE_DATA;
			}
			break;

		case TPPSIGN_STATE_CLOSE_DATA:
			if (ctx->dataOpen.ident == 0U) {
				ctx->state = TPPSIGN_STATE_FINALIZE_SIGNATURE;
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
				tppSignSetError(inst, ctx, ctx->dataClose.status);
				break;
			}

			ctx->dataOpen.ident = 0U;
			ctx->state = TPPSIGN_STATE_FINALIZE_SIGNATURE;
			break;

		case TPPSIGN_STATE_FINALIZE_SIGNATURE:
			if (ctx->shaInitialized == 0U) {
				tppSignSetError(inst, ctx, TPPSIGN_STATUS_CRYPTO_SIGN);
				break;
			}

			{
				unsigned char digest[64];
				size_t base64Len;
				crypto_sha512_final(&ctx->shaCtx, digest);
				ctx->shaInitialized = 0U;

				if ((ctx->signatureBuffer == 0) || (ctx->signatureBufferCapacity < 64U)) {
					tppSignFreeBuffer(&ctx->signatureBuffer, ctx->signatureBufferCapacity);
					ctx->signatureBuffer = (unsigned char*)malloc(64U);
					if (ctx->signatureBuffer == 0) {
						memset(digest, 0, sizeof(digest));
						tppSignSetError(inst, ctx, TPPSIGN_STATUS_NO_MEMORY);
						break;
					}
					ctx->signatureBufferCapacity = 64U;
				}

				crypto_ed25519_sign(ctx->signatureBuffer, ctx->privateKeyExpanded, digest, sizeof(digest));
				memset(ctx->privateKeyExpanded, 0, sizeof(ctx->privateKeyExpanded));
				memset(ctx->publicKey, 0, sizeof(ctx->publicKey));
				ctx->signatureLength = 64U;

				base64Len = tppCryptoBase64EncodedLength(ctx->signatureLength);
				if ((ctx->signatureBase64 == 0) || (ctx->signatureBase64Capacity < (base64Len + 1U))) {
					tppSignFreeBuffer(&ctx->signatureBase64, ctx->signatureBase64Capacity);
					ctx->signatureBase64 = (unsigned char*)malloc(base64Len + 1U);
					if (ctx->signatureBase64 == 0) {
						memset(digest, 0, sizeof(digest));
						tppSignSetError(inst, ctx, TPPSIGN_STATUS_NO_MEMORY);
						break;
					}
					ctx->signatureBase64Capacity = base64Len + 1U;
				}

				tppCryptoBase64Encode(ctx->signatureBase64, ctx->signatureBuffer, ctx->signatureLength);
				ctx->signatureBase64[base64Len] = 0U;
				ctx->signatureBase64Length = (unsigned long)base64Len;
				memset(digest, 0, sizeof(digest));
			}

			ctx->state = TPPSIGN_STATE_PREPARE_SIGNATURE_FILE;
			break;

		case TPPSIGN_STATE_PREPARE_SIGNATURE_FILE:
			if (ctx->sigDelete.enable == 0U) {
				ctx->sigDelete.pDevice = (unsigned long)inst->FileDevice;
				ctx->sigDelete.pName = (unsigned long)inst->SignatureFile;
				ctx->sigDelete.enable = 1U;
			}

			FileDelete(&ctx->sigDelete);
			inst->Status = ctx->sigDelete.status;

			if (ctx->sigDelete.status == ERR_FUB_BUSY) {
				break;
			}

			ctx->sigDelete.enable = 0U;

			if ((ctx->sigDelete.status != 0U) && (ctx->sigDelete.status != fiERR_FILE_NOT_FOUND)) {
				tppSignSetError(inst, ctx, ctx->sigDelete.status);
				break;
			}

			ctx->state = TPPSIGN_STATE_CREATE_SIGNATURE_FILE;
			break;

		case TPPSIGN_STATE_CREATE_SIGNATURE_FILE:
			if (ctx->signatureBase64 == 0) {
				tppSignSetError(inst, ctx, TPPSIGN_STATUS_NO_MEMORY);
				break;
			}

			if (ctx->sigCreate.enable == 0U) {
				ctx->sigCreate.pDevice = (unsigned long)inst->FileDevice;
				ctx->sigCreate.pFile = (unsigned long)inst->SignatureFile;
				ctx->sigCreate.enable = 1U;
			}

			FileCreate(&ctx->sigCreate);
			inst->Status = ctx->sigCreate.status;

			if (ctx->sigCreate.status == ERR_FUB_BUSY) {
				break;
			}

			ctx->sigCreate.enable = 0U;

			if (ctx->sigCreate.status != 0U) {
				tppSignSetError(inst, ctx, ctx->sigCreate.status);
				break;
			}

			ctx->state = TPPSIGN_STATE_WRITE_SIGNATURE;
			break;

		case TPPSIGN_STATE_WRITE_SIGNATURE:
			if (ctx->signatureBase64 == 0) {
				tppSignSetError(inst, ctx, TPPSIGN_STATUS_NO_MEMORY);
				break;
			}

			if (ctx->sigWrite.enable == 0U) {
				ctx->sigWrite.ident = ctx->sigCreate.ident;
				ctx->sigWrite.offset = 0U;
				ctx->sigWrite.pSrc = (unsigned long)ctx->signatureBase64;
				ctx->sigWrite.len = ctx->signatureBase64Length;
				ctx->sigWrite.enable = 1U;
			}

			FileWrite(&ctx->sigWrite);
			inst->Status = ctx->sigWrite.status;

			if (ctx->sigWrite.status == ERR_FUB_BUSY) {
				break;
			}

			ctx->sigWrite.enable = 0U;

			if (ctx->sigWrite.status != 0U) {
				tppSignSetError(inst, ctx, ctx->sigWrite.status);
				break;
			}

			ctx->state = TPPSIGN_STATE_CLOSE_SIGNATURE;
			break;

		case TPPSIGN_STATE_CLOSE_SIGNATURE:
			if (ctx->sigClose.enable == 0U) {
				ctx->sigClose.ident = ctx->sigCreate.ident;
				ctx->sigClose.enable = 1U;
			}

			FileClose(&ctx->sigClose);
			inst->Status = ctx->sigClose.status;

			if (ctx->sigClose.status == ERR_FUB_BUSY) {
				break;
			}

			ctx->sigClose.enable = 0U;

			if (ctx->sigClose.status != 0U) {
				tppSignSetError(inst, ctx, ctx->sigClose.status);
				break;
			}

			ctx->sigCreate.ident = 0U;
			inst->Busy = 0;
			inst->Done = 1;
			inst->Error = 0;
			inst->Status = TPPSIGN_STATUS_OK;
			ctx->state = TPPSIGN_STATE_COMPLETE;
			break;

		case TPPSIGN_STATE_COMPLETE:
			inst->Busy = 0;
			inst->Done = 1;
			inst->Error = 0;
			inst->Status = TPPSIGN_STATUS_OK;
			break;

		case TPPSIGN_STATE_ERROR_CLEANUP:
			tppSignCleanupFiles(inst, ctx);
			break;

		case TPPSIGN_STATE_ERROR:
			inst->Busy = 0;
			inst->Done = 0;
			if (ctx->pendingStatus != TPPSIGN_STATUS_OK) {
				inst->Error = 1;
				inst->Status = ctx->pendingStatus;
			} else {
				inst->Error = 0;
				inst->Status = TPPSIGN_STATUS_OK;
			}
			break;

		default:
			tppSignSetError(inst, ctx, TPPSIGN_STATUS_INVALID_INPUT);
			break;
	}
}
