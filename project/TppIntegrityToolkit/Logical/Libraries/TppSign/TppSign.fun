
FUNCTION_BLOCK TppVerifyFile
	VAR_INPUT
		Execute : BOOL;
		FileName : STRING[80];
		SignatureFile : STRING[80];
		FileDevice : STRING[80];
		PublicKey : STRING[80];
	END_VAR
	VAR_OUTPUT
		Verified : BOOL;
		Busy : BOOL;
		Done : BOOL;
		Error : BOOL;
		Status : UINT;
	END_VAR
END_FUNCTION_BLOCK

FUNCTION_BLOCK TppSignFile
	VAR_INPUT
		Execute : BOOL;
		FileName : STRING[80];
		SignatureFile : STRING[80];
		FileDevice : STRING[80];
		PrivateKey : STRING[80];
	END_VAR
	VAR_OUTPUT
		Busy : BOOL;
		Done : BOOL;
		Error : BOOL;
		Status : UINT;
	END_VAR
END_FUNCTION_BLOCK

FUNCTION_BLOCK TppGenerateKeyPair
	VAR_INPUT
		Execute : BOOL;
		FileDevice : STRING[80];
		PrivateKeyFile : STRING[80];
		PublicKeyFile : STRING[80];
	END_VAR
	VAR_OUTPUT
		Busy : BOOL;
		Done : BOOL;
		Error : BOOL;
		Status : UINT;
	END_VAR
END_FUNCTION_BLOCK
