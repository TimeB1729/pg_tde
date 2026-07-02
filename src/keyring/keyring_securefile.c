/*
 * Implements the secure file provider keyring routines.
 */

#include "postgres.h"

#include <unistd.h>

#include "common/file_perm.h"
#include "storage/fd.h"
#include "utils/wait_event.h"

#include "catalog/tde_keyring.h"
#include "keyring/keyring_api.h"
#include "keyring/keyring_securefile.h"

#ifdef FRONTEND
#include "pg_tde_fe.h"
#endif

static KeyInfo *get_key_by_name(GenericKeyring *keyring, const char *key_name, KeyringReturnCode *return_code);
static void set_key_by_name(GenericKeyring *keyring, KeyInfo *key);
static void validate(GenericKeyring *keyring);

static const TDEKeyringRoutine keyringSecureFileRoutine = {
	.keyring_get_key = get_key_by_name,
	.keyring_store_key = set_key_by_name,
	.keyring_validate = validate,
};

static const unsigned char embedded_key[16] = {
    0x11, 0x22, 0x33, 0x44,
    0x55, 0x66, 0x77, 0x88,
    0x99, 0xAA, 0xBB, 0xCC,
    0xDD, 0xEE, 0xFF, 0x00
};

void
InstallSecureFileKeyring(void)
{
	elog(LOG, "[TEMP] InstallSecureFileKeyring() called - Registering provider");
	RegisterKeyProviderType(&keyringSecureFileRoutine, SECURE_FILE_KEY_PROVIDER);
}

static KeyInfo *
get_key_by_name(GenericKeyring *keyring, const char *key_name, KeyringReturnCode *return_code)
{
	elog(LOG, "[TEMP] SecureFile GET handler invoked for key \"%s\"", key_name);

	KeyInfo    *key = NULL;

	(void) keyring;

	*return_code = KEYRING_CODE_SUCCESS;

	key = palloc0_object(KeyInfo);

	strncpy(key->name, key_name, sizeof(key->name) - 1);
	key->name[sizeof(key->name) - 1] = '\0';

	memcpy(key->data.data, embedded_key, sizeof(embedded_key));
	key->data.len = sizeof(embedded_key);

	return key;
}

static void
set_key_by_name(GenericKeyring *keyring, KeyInfo *key)
{
	elog(LOG, "[TEMP] SecureFile STORE handler invoked");

	(void) keyring;
	(void) key;
}

static void
validate(GenericKeyring *keyring)
{
	elog(LOG, "[TEMP] SecureFile VALIDATE handler invoked");

	(void) keyring;

}