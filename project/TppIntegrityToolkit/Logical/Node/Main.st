PROGRAM _INIT
	(* Initialize Demo interface defaults. *)
	Demo.Commands.Start := FALSE;
	Demo.Commands.Reset := FALSE;
	Demo.Parameters.FileDevice := DEMO_FILE_DEVICE_DEFAULT;
	Demo.Parameters.SignPrivateKey := DEMO_SIGN_PRIVATE_KEY_DEFAULT;
	Demo.Parameters.SignPublicKey := DEMO_SIGN_PUBLIC_KEY_DEFAULT;
	Demo.Parameters.VerifyFile := DEMO_VERIFY_FILE_DEFAULT;
	Demo.Parameters.VerifySignature := DEMO_VERIFY_SIGNATURE_DEFAULT;
	Demo.Parameters.VerifyPublicKey := DEMO_VERIFY_PUBLIC_KEY_DEFAULT;
	Demo.Parameters.SignFile := DEMO_SIGN_FILE_DEFAULT;
	Demo.Parameters.SignSignature := DEMO_SIGN_SIGNATURE_DEFAULT;
	Demo.Status.KeyGenerated := FALSE;
	Demo.Status.FileVerified := FALSE;
	Demo.Status.FileSigned := FALSE;
	Demo.Status.Busy := FALSE;
	Demo.Status.Done := FALSE;
	Demo.Status.Error := FALSE;
	Demo.State := DEMO_IDLE;
	Demo.SubState := 0;
	TppGenerateKeyPair_0.Execute := FALSE;
	TppVerifyFile_0.Execute := FALSE;
	TppSignFile_0.Execute := FALSE;
END_PROGRAM

PROGRAM _CYCLIC
	IF Demo.Commands.Reset THEN
		Demo.Commands.Reset := FALSE;
		Demo.Commands.Start := FALSE;
		Demo.Status.KeyGenerated := FALSE;
		Demo.Status.FileVerified := FALSE;
		Demo.Status.FileSigned := FALSE;
		Demo.Status.Busy := FALSE;
		Demo.Status.Done := FALSE;
		Demo.Status.Error := FALSE;
		Demo.State := DEMO_IDLE;
		Demo.SubState := 0;
		TppGenerateKeyPair_0.Execute := FALSE;
		TppVerifyFile_0.Execute := FALSE;
		TppSignFile_0.Execute := FALSE;
	END_IF;

	TppGenerateKeyPair_0.FileDevice := Demo.Parameters.FileDevice;
	TppGenerateKeyPair_0.PrivateKeyFile := Demo.Parameters.SignPrivateKey;
	TppGenerateKeyPair_0.PublicKeyFile := Demo.Parameters.SignPublicKey;
	TppVerifyFile_0.FileDevice := Demo.Parameters.FileDevice;
	TppVerifyFile_0.FileName := Demo.Parameters.VerifyFile;
	TppVerifyFile_0.SignatureFile := Demo.Parameters.VerifySignature;
	TppVerifyFile_0.PublicKey := Demo.Parameters.VerifyPublicKey;
	TppSignFile_0.FileDevice := Demo.Parameters.FileDevice;
	TppSignFile_0.FileName := Demo.Parameters.SignFile;
	TppSignFile_0.SignatureFile := Demo.Parameters.SignSignature;
	TppSignFile_0.PrivateKey := Demo.Parameters.SignPrivateKey;

	Demo.Status.Busy := (Demo.State <> DEMO_IDLE) AND (Demo.State <> DEMO_COMPLETE) AND (Demo.State <> DEMO_ERROR);

	CASE Demo.State OF
		DEMO_IDLE:
			Demo.SubState := 0;
			TppGenerateKeyPair_0.Execute := FALSE;
			TppVerifyFile_0.Execute := FALSE;
			TppSignFile_0.Execute := FALSE;
			IF Demo.Commands.Start THEN
				Demo.Commands.Start := FALSE;
				Demo.Status.KeyGenerated := FALSE;
				Demo.Status.FileVerified := FALSE;
				Demo.Status.FileSigned := FALSE;
				Demo.Status.Done := FALSE;
				Demo.Status.Error := FALSE;
				Demo.State := DEMO_GENERATE_KEY;
				Demo.SubState := 0;
			END_IF;

		DEMO_GENERATE_KEY:
			CASE Demo.SubState OF
				0:
					TppGenerateKeyPair_0.Execute := TRUE;
					TppVerifyFile_0.Execute := FALSE;
					TppSignFile_0.Execute := FALSE;
					Demo.SubState := 10;

				10:
					IF TppGenerateKeyPair_0.Done THEN
						Demo.Status.KeyGenerated := TRUE;
						TppGenerateKeyPair_0.Execute := FALSE;
						Demo.SubState := 20;
					ELSIF TppGenerateKeyPair_0.Error THEN
						TppGenerateKeyPair_0.Execute := FALSE;
						Demo.Status.Error := TRUE;
						Demo.State := DEMO_ERROR;
						Demo.SubState := 0;
					END_IF;

				20:
					IF NOT TppGenerateKeyPair_0.Busy THEN
						Demo.State := DEMO_VERIFY_FILE;
						Demo.SubState := 0;
					END_IF;

				ELSE
					Demo.SubState := 0;
				END_CASE;

		DEMO_VERIFY_FILE:
			CASE Demo.SubState OF
				0:
					TppGenerateKeyPair_0.Execute := FALSE;
					TppVerifyFile_0.Execute := TRUE;
					TppSignFile_0.Execute := FALSE;
					Demo.SubState := 10;

				10:
					IF TppVerifyFile_0.Done THEN
						IF TppVerifyFile_0.Verified THEN
							Demo.Status.FileVerified := TRUE;
							TppVerifyFile_0.Execute := FALSE;
							Demo.SubState := 20;
						ELSE
							TppVerifyFile_0.Execute := FALSE;
							Demo.Status.Error := TRUE;
							Demo.State := DEMO_ERROR;
							Demo.SubState := 0;
						END_IF;
					ELSIF TppVerifyFile_0.Error THEN
						TppVerifyFile_0.Execute := FALSE;
						Demo.Status.Error := TRUE;
						Demo.State := DEMO_ERROR;
						Demo.SubState := 0;
					END_IF;

				20:
					IF NOT TppVerifyFile_0.Busy THEN
						Demo.State := DEMO_SIGN_FILE;
						Demo.SubState := 0;
					END_IF;

				ELSE
					Demo.SubState := 0;
				END_CASE;

		DEMO_SIGN_FILE:
			CASE Demo.SubState OF
				0:
					TppGenerateKeyPair_0.Execute := FALSE;
					TppVerifyFile_0.Execute := FALSE;
					TppSignFile_0.Execute := TRUE;
					Demo.SubState := 10;

				10:
					IF TppSignFile_0.Done THEN
						Demo.Status.FileSigned := TRUE;
						TppSignFile_0.Execute := FALSE;
						Demo.SubState := 20;
					ELSIF TppSignFile_0.Error THEN
						TppSignFile_0.Execute := FALSE;
						Demo.Status.Error := TRUE;
						Demo.State := DEMO_ERROR;
						Demo.SubState := 0;
					END_IF;

				20:
					IF NOT TppSignFile_0.Busy THEN
						Demo.State := DEMO_COMPLETE;
						Demo.SubState := 0;
					END_IF;

				ELSE
					Demo.SubState := 0;
				END_CASE;

		DEMO_COMPLETE:
			Demo.SubState := 0;
			Demo.Status.Done := TRUE;
			Demo.Status.Busy := FALSE;
			TppGenerateKeyPair_0.Execute := FALSE;
			TppVerifyFile_0.Execute := FALSE;
			TppSignFile_0.Execute := FALSE;
			IF Demo.Commands.Start THEN
				Demo.Commands.Start := FALSE;
				Demo.Status.KeyGenerated := FALSE;
				Demo.Status.FileVerified := FALSE;
				Demo.Status.FileSigned := FALSE;
				Demo.Status.Done := FALSE;
				Demo.Status.Error := FALSE;
				Demo.State := DEMO_GENERATE_KEY;
				Demo.SubState := 0;
			END_IF;

		DEMO_ERROR:
			Demo.SubState := 0;
			Demo.Status.Busy := FALSE;
			TppGenerateKeyPair_0.Execute := FALSE;
			TppVerifyFile_0.Execute := FALSE;
			TppSignFile_0.Execute := FALSE;
	END_CASE;

	TppGenerateKeyPair_0();
	TppVerifyFile_0();
	TppSignFile_0();
END_PROGRAM

PROGRAM _EXIT
	Demo.Commands.Start := FALSE;
	Demo.Commands.Reset := FALSE;
	Demo.Status.Busy := FALSE;
	TppGenerateKeyPair_0.Execute := FALSE;
	TppVerifyFile_0.Execute := FALSE;
	TppSignFile_0.Execute := FALSE;
	TppGenerateKeyPair_0();
	TppVerifyFile_0();
	TppSignFile_0();
END_PROGRAM


