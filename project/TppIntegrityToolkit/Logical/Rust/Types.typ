TYPE
  DEMO_STATE :
    (
    DEMO_IDLE,
    DEMO_GENERATE_KEY,
    DEMO_VERIFY_FILE,
    DEMO_SIGN_FILE,
    DEMO_COMPLETE,
    DEMO_ERROR
    );
  DemoCommandInterface : STRUCT
    Start : BOOL;
    Reset : BOOL;
  END_STRUCT;
  DemoParameterInterface : STRUCT
    FileDevice : STRING[80];
    SignPrivateKey : STRING[80];
    SignPublicKey : STRING[80];
    VerifyFile : STRING[80];
    VerifySignature : STRING[80];
    VerifyPublicKey : STRING[80];
    SignFile : STRING[80];
    SignSignature : STRING[80];
  END_STRUCT;
  DemoStatusInterface : STRUCT
    KeyGenerated : BOOL;
    FileVerified : BOOL;
    FileSigned : BOOL;
    Busy : BOOL;
    Done : BOOL;
    Error : BOOL;
  END_STRUCT;
  DemoInterface : STRUCT
    Commands : DemoCommandInterface;
    Parameters : DemoParameterInterface;
    Status : DemoStatusInterface;
    State : DEMO_STATE;
    SubState : UINT;
  END_STRUCT;
END_TYPE
