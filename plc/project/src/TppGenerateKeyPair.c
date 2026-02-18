#include <TppSign.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>

#include "monocypher-4.0.2/src/monocypher.h"
#include "monocypher-4.0.2/src/optional/monocypher-ed25519.h"
#include "TppCryptoHelpers.h"

#define TPPKEY_MAX_INSTANCES 8U

#define TPPKEY_STATUS_OK 0U
#define TPPKEY_STATUS_INVALID_INPUT 0x7300U
#define TPPKEY_STATUS_NO_MEMORY 0x7301U
#define TPPKEY_STATUS_LENGTH 0x7302U
#define TPPKEY_STATUS_CRYPTO_BASE 0xE200U
#define TPPKEY_STATUS_CRYPTO_RANDOM (TPPKEY_STATUS_CRYPTO_BASE | 0x0001U)
#define TPPKEY_STATUS_CRYPTO_ENCODE (TPPKEY_STATUS_CRYPTO_BASE | 0x0002U)

#define TPPKEY_STATE_IDLE 0U
#define TPPKEY_STATE_VALIDATE 1U
#define TPPKEY_STATE_GENERATE 2U
#define TPPKEY_STATE_DELETE_PRIVATE 3U
#define TPPKEY_STATE_CREATE_PRIVATE 4U
#define TPPKEY_STATE_WRITE_PRIVATE 5U
#define TPPKEY_STATE_CLOSE_PRIVATE 6U
#define TPPKEY_STATE_DELETE_PUBLIC 7U
#define TPPKEY_STATE_CREATE_PUBLIC 8U
#define TPPKEY_STATE_WRITE_PUBLIC 9U
#define TPPKEY_STATE_CLOSE_PUBLIC 10U
#define TPPKEY_STATE_COMPLETE 11U
#define TPPKEY_STATE_ERROR_CLEANUP 240U
#define TPPKEY_STATE_ERROR 241U

typedef struct {
	FileDelete_typ privateDelete;
	FileCreate_typ privateCreate;
	FileWrite_typ privateWrite;
	FileClose_typ privateClose;

	FileDelete_typ publicDelete;
	FileCreate_typ publicCreate;
	FileWrite_typ publicWrite;
	FileClose_typ publicClose;

	unsigned char* privatePem;
	unsigned char* publicPem;
	unsigned long privatePemLength;
	unsigned long publicPemLength;

	unsigned short pendingStatus;
	unsigned char state;
	unsigned char cleanupStep;
} TppGenerateKeyPairContext;

typedef struct {
	struct TppGenerateKeyPair* inst;
	TppGenerateKeyPairContext context;
} TppGenerateKeyPairSlot;

static TppGenerateKeyPairSlot g_tppKeySlots[TPPKEY_MAX_INSTANCES];

static void tppKeyFreeBuffer(unsigned char** buffer, unsigned long length)
{
	if ((buffer != 0) && (*buffer != 0)) {
		if (length > 0U) {
			memset(*buffer, 0, length);
		}
		free(*buffer);
		*buffer = 0;
	}
}

static unsigned short tppKeyGenerateSeed(unsigned char seed[32])
{
	size_t i;
	unsigned long mix = (unsigned long)clock();
	time_t now = time(0);

	mix ^= (unsigned long)(uintptr_t)seed;
	mix ^= (unsigned long)now;

	if (mix == 0U) {
		mix = 0x1A2B3C4DU;
	}

	srand((unsigned int)(mix ^ (unsigned long)(uintptr_t)&mix));

	for (i = 0U; i < 32U; ++i) {
		unsigned long lcg;
		mix = (mix * 1664525UL) + 1013904223UL;
		lcg = ((unsigned long)rand() << 16U) ^ (unsigned long)rand() ^ mix;
		seed[i] = (unsigned char)(lcg & 0xFFU);
	}

	return TPP_CRYPTO_STATUS_OK;
}

static TppGenerateKeyPairContext* tppKeyFetchContext(struct TppGenerateKeyPair* inst, plcbit create)
{
	unsigned int i;

	for (i = 0U; i < TPPKEY_MAX_INSTANCES; ++i) {
		if (g_tppKeySlots[i].inst == inst) {
			return &g_tppKeySlots[i].context;
		}
	}

	if (!create) {
		return 0;
	}

	for (i = 0U; i < TPPKEY_MAX_INSTANCES; ++i) {
		if (g_tppKeySlots[i].inst == 0) {
			g_tppKeySlots[i].inst = inst;
			memset(&g_tppKeySlots[i].context, 0, sizeof(TppGenerateKeyPairContext));
			return &g_tppKeySlots[i].context;
		}
	}

	return 0;
}

static plcbit tppKeyAllFilesClosed(const TppGenerateKeyPairContext* ctx)
{
	if (ctx == 0) {
		return 1;
	}

	if (ctx->privateCreate.ident != 0U) {
		return 0;
	}

	if (ctx->publicCreate.ident != 0U) {
		return 0;
	}

	return 1;
}

static void tppKeyReleaseContext(struct TppGenerateKeyPair* inst)
{
	unsigned int i;

	for (i = 0U; i < TPPKEY_MAX_INSTANCES; ++i) {
		if (g_tppKeySlots[i].inst == inst) {
			TppGenerateKeyPairContext* ctx = &g_tppKeySlots[i].context;

			tppKeyFreeBuffer(&ctx->privatePem, ctx->privatePemLength);
			tppKeyFreeBuffer(&ctx->publicPem, ctx->publicPemLength);

			memset(ctx, 0, sizeof(TppGenerateKeyPairContext));
			g_tppKeySlots[i].inst = 0;
			break;
		}
	}
}

static void tppKeyResetInstance(struct TppGenerateKeyPair* inst)
{
	inst->Busy = 0;
	inst->Done = 0;
	inst->Error = 0;
	inst->Status = TPPKEY_STATUS_OK;
}

static void tppKeySetError(struct TppGenerateKeyPair* inst, TppGenerateKeyPairContext* ctx, unsigned short status)
{
	inst->Busy = 0;
	inst->Done = 0;
	inst->Error = 1;
	inst->Status = status;

	if (ctx != 0) {
		ctx->pendingStatus = status;
		ctx->cleanupStep = 0U;
		ctx->state = TPPKEY_STATE_ERROR_CLEANUP;
	}
}

static void tppKeyCleanupFiles(struct TppGenerateKeyPair* inst, TppGenerateKeyPairContext* ctx)
{
	if (ctx == 0) {
		inst->Busy = 0;
		inst->Done = 0;
		inst->Error = 1;
		if (inst->Status == TPPKEY_STATUS_OK) {
			inst->Status = TPPKEY_STATUS_NO_MEMORY;
		}
		return;
	}

	switch (ctx->cleanupStep) {
	case 0U:
		if (ctx->privateCreate.ident != 0U) {
			if (ctx->privateClose.enable == 0U) {
				ctx->privateClose.ident = ctx->privateCreate.ident;
				ctx->privateClose.enable = 1U;
			}
			FileClose(&ctx->privateClose);
			inst->Status = ctx->privateClose.status;
			if (ctx->privateClose.status == ERR_FUB_BUSY) {
				return;
			}
			ctx->privateClose.enable = 0U;
			if (ctx->privateClose.status == 0U) {
				ctx->privateCreate.ident = 0U;
			}
			++ctx->cleanupStep;
			return;
		}
		++ctx->cleanupStep;
		break;

	case 1U:
		if (ctx->publicCreate.ident != 0U) {
			if (ctx->publicClose.enable == 0U) {
				ctx->publicClose.ident = ctx->publicCreate.ident;
				ctx->publicClose.enable = 1U;
			}
			FileClose(&ctx->publicClose);
			inst->Status = ctx->publicClose.status;
			if (ctx->publicClose.status == ERR_FUB_BUSY) {
				return;
			}
			ctx->publicClose.enable = 0U;
			if (ctx->publicClose.status == 0U) {
				ctx->publicCreate.ident = 0U;
			}
			++ctx->cleanupStep;
			return;
		}
		++ctx->cleanupStep;
		break;

	default:
		ctx->state = TPPKEY_STATE_ERROR;
		break;
	}
}

_BUR_PUBLIC void TppGenerateKeyPair(struct TppGenerateKeyPair* inst)
{
	TppGenerateKeyPairContext* ctx;

	if (inst == 0) {
		return;
	}

	ctx = tppKeyFetchContext(inst, 0);

	if (!inst->Execute) {
		if (ctx == 0) {
			tppKeyResetInstance(inst);
			return;
		}

		if ((ctx->state == TPPKEY_STATE_IDLE) || (ctx->state == TPPKEY_STATE_COMPLETE) || (ctx->state == TPPKEY_STATE_ERROR)) {
			if (tppKeyAllFilesClosed(ctx)) {
				tppKeyReleaseContext(inst);
				tppKeyResetInstance(inst);
				return;
			}
		}

		if (ctx->state != TPPKEY_STATE_ERROR_CLEANUP) {
			ctx->pendingStatus = TPPKEY_STATUS_OK;
			ctx->cleanupStep = 0U;
			ctx->state = TPPKEY_STATE_ERROR_CLEANUP;
		}
	}

	if (ctx == 0) {
		ctx = tppKeyFetchContext(inst, inst->Execute);
		if (ctx == 0) {
			if (inst->Execute) {
				inst->Busy = 0;
				inst->Done = 0;
				inst->Error = 1;
				inst->Status = TPPKEY_STATUS_NO_MEMORY;
			} else {
				tppKeyResetInstance(inst);
			}
			return;
		}
		ctx->state = TPPKEY_STATE_IDLE;
	}

	switch (ctx->state) {
	case TPPKEY_STATE_IDLE:
		if (!inst->Execute) {
			inst->Busy = 0;
			inst->Done = 0;
			inst->Error = 0;
			inst->Status = TPPKEY_STATUS_OK;
			break;
		}
		inst->Busy = 1;
		inst->Done = 0;
		inst->Error = 0;
		inst->Status = TPPKEY_STATUS_OK;
		ctx->state = TPPKEY_STATE_VALIDATE;
		break;

	case TPPKEY_STATE_VALIDATE:
		if ((inst->FileDevice[0] == '\0') || (inst->PrivateKeyFile[0] == '\0') || (inst->PublicKeyFile[0] == '\0')) {
			tppKeySetError(inst, ctx, TPPKEY_STATUS_INVALID_INPUT);
			break;
		}
		ctx->state = TPPKEY_STATE_GENERATE;
		break;

	case TPPKEY_STATE_GENERATE: {
		unsigned char seed[32];
		unsigned char privateExpanded[64];
		unsigned char publicKey[32];
		unsigned char* privateDer = 0;
		size_t privateDerLength = 0U;
		unsigned char* publicDer = 0;
		size_t publicDerLength = 0U;
		unsigned char* privatePem = 0;
		size_t privatePemLength = 0U;
		unsigned char* publicPem = 0;
		size_t publicPemLength = 0U;
		unsigned short status;

		tppKeyFreeBuffer(&ctx->privatePem, ctx->privatePemLength);
		tppKeyFreeBuffer(&ctx->publicPem, ctx->publicPemLength);
		ctx->privatePemLength = 0U;
		ctx->publicPemLength = 0U;

		status = tppKeyGenerateSeed(seed);
		if (status != TPP_CRYPTO_STATUS_OK) {
			tppKeySetError(inst, ctx, TPPKEY_STATUS_CRYPTO_RANDOM);
			break;
		}

		crypto_ed25519_key_pair(privateExpanded, publicKey, seed);
		memset(seed, 0, sizeof(seed));

		status = tppCryptoEncodePkcs8Ed25519(privateExpanded, &privateDer, &privateDerLength);
		memset(privateExpanded, 0, sizeof(privateExpanded));
		if (status != TPP_CRYPTO_STATUS_OK) {
			tppKeySetError(inst, ctx, (status == TPP_CRYPTO_STATUS_NO_MEMORY) ? TPPKEY_STATUS_NO_MEMORY : TPPKEY_STATUS_CRYPTO_ENCODE);
			break;
		}

		status = tppCryptoEncodePem("-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----", privateDer, privateDerLength, &privatePem, &privatePemLength);
		if (privateDer != 0) {
			memset(privateDer, 0, privateDerLength);
			free(privateDer);
		}
		if (status != TPP_CRYPTO_STATUS_OK) {
			tppKeyFreeBuffer(&privatePem, (unsigned long)privatePemLength);
			tppKeySetError(inst, ctx, (status == TPP_CRYPTO_STATUS_NO_MEMORY) ? TPPKEY_STATUS_NO_MEMORY : TPPKEY_STATUS_CRYPTO_ENCODE);
			break;
		}

		status = tppCryptoEncodeSpkiEd25519(publicKey, &publicDer, &publicDerLength);
		memset(publicKey, 0, sizeof(publicKey));
		if (status != TPP_CRYPTO_STATUS_OK) {
			tppKeyFreeBuffer(&privatePem, (unsigned long)privatePemLength);
			tppKeySetError(inst, ctx, (status == TPP_CRYPTO_STATUS_NO_MEMORY) ? TPPKEY_STATUS_NO_MEMORY : TPPKEY_STATUS_CRYPTO_ENCODE);
			if (publicDer != 0) {
				memset(publicDer, 0, publicDerLength);
				free(publicDer);
			}
			break;
		}

		status = tppCryptoEncodePem("-----BEGIN PUBLIC KEY-----", "-----END PUBLIC KEY-----", publicDer, publicDerLength, &publicPem, &publicPemLength);
		if (publicDer != 0) {
			memset(publicDer, 0, publicDerLength);
			free(publicDer);
		}
		if (status != TPP_CRYPTO_STATUS_OK) {
			tppKeyFreeBuffer(&privatePem, (unsigned long)privatePemLength);
			tppKeyFreeBuffer(&publicPem, (unsigned long)publicPemLength);
			tppKeySetError(inst, ctx, (status == TPP_CRYPTO_STATUS_NO_MEMORY) ? TPPKEY_STATUS_NO_MEMORY : TPPKEY_STATUS_CRYPTO_ENCODE);
			break;
		}

		if ((privatePemLength > 0xFFFFFFFFUL) || (publicPemLength > 0xFFFFFFFFUL)) {
			tppKeyFreeBuffer(&privatePem, (unsigned long)privatePemLength);
			tppKeyFreeBuffer(&publicPem, (unsigned long)publicPemLength);
			tppKeySetError(inst, ctx, TPPKEY_STATUS_LENGTH);
			break;
		}

		ctx->privatePem = privatePem;
		ctx->publicPem = publicPem;
		ctx->privatePemLength = (unsigned long)privatePemLength;
		ctx->publicPemLength = (unsigned long)publicPemLength;
		ctx->state = TPPKEY_STATE_DELETE_PRIVATE;
		break;
	}

	case TPPKEY_STATE_DELETE_PRIVATE:
		if (ctx->privatePem == 0) {
			tppKeySetError(inst, ctx, TPPKEY_STATUS_NO_MEMORY);
			break;
		}

		if (ctx->privateDelete.enable == 0U) {
			ctx->privateDelete.pDevice = (unsigned long)inst->FileDevice;
			ctx->privateDelete.pName = (unsigned long)inst->PrivateKeyFile;
			ctx->privateDelete.enable = 1U;
		}

		FileDelete(&ctx->privateDelete);
		inst->Status = ctx->privateDelete.status;

		if (ctx->privateDelete.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->privateDelete.enable = 0U;

		if ((ctx->privateDelete.status != 0U) && (ctx->privateDelete.status != fiERR_FILE_NOT_FOUND)) {
			tppKeySetError(inst, ctx, ctx->privateDelete.status);
			break;
		}

		ctx->state = TPPKEY_STATE_CREATE_PRIVATE;
		break;

	case TPPKEY_STATE_CREATE_PRIVATE:
		if (ctx->privatePem == 0) {
			tppKeySetError(inst, ctx, TPPKEY_STATUS_NO_MEMORY);
			break;
		}

		if (ctx->privateCreate.enable == 0U) {
			ctx->privateCreate.pDevice = (unsigned long)inst->FileDevice;
			ctx->privateCreate.pFile = (unsigned long)inst->PrivateKeyFile;
			ctx->privateCreate.enable = 1U;
		}

		FileCreate(&ctx->privateCreate);
		inst->Status = ctx->privateCreate.status;

		if (ctx->privateCreate.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->privateCreate.enable = 0U;

		if (ctx->privateCreate.status != 0U) {
			tppKeySetError(inst, ctx, ctx->privateCreate.status);
			break;
		}

		ctx->state = TPPKEY_STATE_WRITE_PRIVATE;
		break;

	case TPPKEY_STATE_WRITE_PRIVATE:
		if (ctx->privatePem == 0) {
			tppKeySetError(inst, ctx, TPPKEY_STATUS_NO_MEMORY);
			break;
		}

		if (ctx->privateWrite.enable == 0U) {
			ctx->privateWrite.ident = ctx->privateCreate.ident;
			ctx->privateWrite.offset = 0U;
			ctx->privateWrite.pSrc = (unsigned long)ctx->privatePem;
			ctx->privateWrite.len = ctx->privatePemLength;
			ctx->privateWrite.enable = 1U;
		}

		FileWrite(&ctx->privateWrite);
		inst->Status = ctx->privateWrite.status;

		if (ctx->privateWrite.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->privateWrite.enable = 0U;

		if (ctx->privateWrite.status != 0U) {
			tppKeySetError(inst, ctx, ctx->privateWrite.status);
			break;
		}

		ctx->state = TPPKEY_STATE_CLOSE_PRIVATE;
		break;

	case TPPKEY_STATE_CLOSE_PRIVATE:
		if (ctx->privateCreate.ident == 0U) {
			ctx->state = TPPKEY_STATE_DELETE_PUBLIC;
			break;
		}

		if (ctx->privateClose.enable == 0U) {
			ctx->privateClose.ident = ctx->privateCreate.ident;
			ctx->privateClose.enable = 1U;
		}

		FileClose(&ctx->privateClose);
		inst->Status = ctx->privateClose.status;

		if (ctx->privateClose.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->privateClose.enable = 0U;

		if (ctx->privateClose.status != 0U) {
			tppKeySetError(inst, ctx, ctx->privateClose.status);
			break;
		}

		ctx->privateCreate.ident = 0U;
		ctx->state = TPPKEY_STATE_DELETE_PUBLIC;
		break;

	case TPPKEY_STATE_DELETE_PUBLIC:
		if (ctx->publicDelete.enable == 0U) {
			ctx->publicDelete.pDevice = (unsigned long)inst->FileDevice;
			ctx->publicDelete.pName = (unsigned long)inst->PublicKeyFile;
			ctx->publicDelete.enable = 1U;
		}

		FileDelete(&ctx->publicDelete);
		inst->Status = ctx->publicDelete.status;

		if (ctx->publicDelete.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->publicDelete.enable = 0U;

		if ((ctx->publicDelete.status != 0U) && (ctx->publicDelete.status != fiERR_FILE_NOT_FOUND)) {
			tppKeySetError(inst, ctx, ctx->publicDelete.status);
			break;
		}

		ctx->state = TPPKEY_STATE_CREATE_PUBLIC;
		break;

	case TPPKEY_STATE_CREATE_PUBLIC:
		if (ctx->publicPem == 0) {
			tppKeySetError(inst, ctx, TPPKEY_STATUS_NO_MEMORY);
			break;
		}

		if (ctx->publicCreate.enable == 0U) {
			ctx->publicCreate.pDevice = (unsigned long)inst->FileDevice;
			ctx->publicCreate.pFile = (unsigned long)inst->PublicKeyFile;
			ctx->publicCreate.enable = 1U;
		}

		FileCreate(&ctx->publicCreate);
		inst->Status = ctx->publicCreate.status;

		if (ctx->publicCreate.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->publicCreate.enable = 0U;

		if (ctx->publicCreate.status != 0U) {
			tppKeySetError(inst, ctx, ctx->publicCreate.status);
			break;
		}

		ctx->state = TPPKEY_STATE_WRITE_PUBLIC;
		break;

	case TPPKEY_STATE_WRITE_PUBLIC:
		if (ctx->publicPem == 0) {
			tppKeySetError(inst, ctx, TPPKEY_STATUS_NO_MEMORY);
			break;
		}

		if (ctx->publicWrite.enable == 0U) {
			ctx->publicWrite.ident = ctx->publicCreate.ident;
			ctx->publicWrite.offset = 0U;
			ctx->publicWrite.pSrc = (unsigned long)ctx->publicPem;
			ctx->publicWrite.len = ctx->publicPemLength;
			ctx->publicWrite.enable = 1U;
		}

		FileWrite(&ctx->publicWrite);
		inst->Status = ctx->publicWrite.status;

		if (ctx->publicWrite.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->publicWrite.enable = 0U;

		if (ctx->publicWrite.status != 0U) {
			tppKeySetError(inst, ctx, ctx->publicWrite.status);
			break;
		}

		ctx->state = TPPKEY_STATE_CLOSE_PUBLIC;
		break;

	case TPPKEY_STATE_CLOSE_PUBLIC:
		if (ctx->publicCreate.ident == 0U) {
			ctx->state = TPPKEY_STATE_COMPLETE;
			break;
		}

		if (ctx->publicClose.enable == 0U) {
			ctx->publicClose.ident = ctx->publicCreate.ident;
			ctx->publicClose.enable = 1U;
		}

		FileClose(&ctx->publicClose);
		inst->Status = ctx->publicClose.status;

		if (ctx->publicClose.status == ERR_FUB_BUSY) {
			break;
		}

		ctx->publicClose.enable = 0U;

		if (ctx->publicClose.status != 0U) {
			tppKeySetError(inst, ctx, ctx->publicClose.status);
			break;
		}

		ctx->publicCreate.ident = 0U;
		ctx->state = TPPKEY_STATE_COMPLETE;
		break;

	case TPPKEY_STATE_COMPLETE:
		inst->Busy = 0;
		inst->Done = 1;
		inst->Error = 0;
		inst->Status = TPPKEY_STATUS_OK;
		break;

	case TPPKEY_STATE_ERROR_CLEANUP:
		tppKeyCleanupFiles(inst, ctx);
		break;

	case TPPKEY_STATE_ERROR:
		inst->Busy = 0;
		inst->Done = 0;
		inst->Error = (ctx->pendingStatus != TPPKEY_STATUS_OK);
		inst->Status = (ctx->pendingStatus != TPPKEY_STATUS_OK) ? ctx->pendingStatus : TPPKEY_STATUS_OK;
		break;

	default:
		tppKeySetError(inst, ctx, TPPKEY_STATUS_INVALID_INPUT);
		break;
	}
}
