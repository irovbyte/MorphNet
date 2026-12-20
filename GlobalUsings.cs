#if MORPHNET_CORE
global using System.Buffers;
global using System.Buffers.Binary;
global using System.Runtime.Intrinsics.Arm;
global using System.Runtime.Intrinsics.X86;
global using System.Security.Cryptography;
global using MorphNet.Core.Crypto;
global using AesArm = System.Runtime.Intrinsics.Arm.Aes;
global using AesX86 = System.Runtime.Intrinsics.X86.Aes;
#elif MORPHNET_CLIENT
#elif MORPHNET_SERVER
#elif MORPHNET_TESTS
global using System.Security.Cryptography;
global using MorphNet.Core.Crypto;
global using MorphNet.Core.Protocol;
global using Rng = System.Security.Cryptography.RandomNumberGenerator;
#endif
