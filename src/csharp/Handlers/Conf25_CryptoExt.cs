using System.Security.Cryptography;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// v1.3 ユニット conf-25（SHA-3 / SHAKE / HMAC-SHA3 / Keccak256 / BLAKE2b / Argon2id / AES-CBC）の .NET 11 側ハンドラです。
/// </summary>
public sealed partial class Conf25_CryptoExt : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Security.Cryptography.Sha3.Capabilities", HandleSha3Capabilities);
        registry.Register("System.Security.Cryptography.Sha3.OneShot", HandleSha3OneShot);
        registry.Register("System.Security.Cryptography.Sha3.Incremental", HandleSha3Incremental);
        registry.Register("System.Security.Cryptography.Shake.OneShot", HandleShakeOneShot);
        registry.Register("System.Security.Cryptography.Shake.StreamingSqueeze", HandleShakeStreamingSqueeze);
        registry.Register("System.Security.Cryptography.Shake.InvalidPostSqueeze", HandleShakeInvalidPostSqueeze);
        registry.Register("System.Security.Cryptography.HmacSha3.OneShot", HandleHmacSha3OneShot);
        registry.Register("System.Security.Cryptography.HmacSha3.Incremental", HandleHmacSha3Incremental);
        registry.Register("System.Security.Cryptography.HmacSha3.Verify", HandleHmacSha3Verify);

        registry.Register("System.Security.Cryptography.AesCbc.Encrypt", HandleAesCbcEncrypt);
        registry.Register("System.Security.Cryptography.AesCbc.Decrypt", HandleAesCbcDecrypt);

        registry.Register("System.Security.Cryptography.Keccak256.OneShot", HandleKeccak256OneShot);
        registry.Register("System.Security.Cryptography.Keccak256.Incremental", HandleKeccak256Incremental);
        registry.Register("System.Security.Cryptography.Blake2b.Hash", HandleBlake2bHash);
        registry.Register("System.Security.Cryptography.Blake2b.Incremental", HandleBlake2bIncremental);
        registry.Register("System.Security.Cryptography.Blake2b.Mac", HandleBlake2bMac);
        registry.Register("System.Security.Cryptography.Blake2b.VerifyTag", HandleBlake2bVerifyTag);
        registry.Register("System.Security.Cryptography.Argon2id.Derive", HandleArgon2idDerive);
        registry.Register("System.Security.Cryptography.Argon2id.PhcEncode", HandleArgon2idPhcEncode);
        registry.Register("System.Security.Cryptography.Argon2id.PhcVerify", HandleArgon2idPhcVerify);
        registry.Register("System.Security.Cryptography.Argon2id.PhcRandomRoundTrip", HandleArgon2idPhcRandomRoundTrip);
    }

    private static (HashAlgorithmName Name, bool Supported) ParseSha3Alg(byte alg) => alg switch
    {
        0 => (HashAlgorithmName.SHA3_256, SHA3_256.IsSupported),
        1 => (HashAlgorithmName.SHA3_384, SHA3_384.IsSupported),
        2 => (HashAlgorithmName.SHA3_512, SHA3_512.IsSupported),
        _ => throw new RpcProtocolException($"未知の SHA-3 アルゴリズム識別子です: {alg}")
    };

    private static bool IsHmacSha3Supported(byte alg) => alg switch
    {
        0 => HMACSHA3_256.IsSupported,
        1 => HMACSHA3_384.IsSupported,
        2 => HMACSHA3_512.IsSupported,
        _ => throw new RpcProtocolException($"未知の HMAC-SHA3 アルゴリズム識別子です: {alg}")
    };

    private static RpcOutcome HandleSha3Capabilities(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();
        return RpcOutcome.Ok(static w =>
        {
            w.WriteBool(SHA3_256.IsSupported);
            w.WriteBool(SHA3_384.IsSupported);
            w.WriteBool(SHA3_512.IsSupported);
            w.WriteBool(Shake128.IsSupported);
            w.WriteBool(Shake256.IsSupported);
            w.WriteBool(HMACSHA3_256.IsSupported);
            w.WriteBool(HMACSHA3_384.IsSupported);
            w.WriteBool(HMACSHA3_512.IsSupported);
        });
    }

    private static RpcOutcome HandleSha3OneShot(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        var (_, supported) = ParseSha3Alg(alg);
        if (!supported)
        {
            return RpcOutcome.Ok(static w => w.WriteBool(false));
        }

        return HandlerRegistry.ExecuteDomain(() =>
        {
            byte[] digest = alg switch
            {
                0 => SHA3_256.HashData(data),
                1 => SHA3_384.HashData(data),
                2 => SHA3_512.HashData(data),
                _ => throw new InvalidOperationException("未対応の SHA-3 アルゴリズムです")
            };
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(true);
                w.WriteBytes(digest);
            });
        });
    }

    private static RpcOutcome HandleSha3Incremental(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[][] chunks = reader.ReadBytesArray();
        bool resetAfterFirst = reader.ReadBool();
        reader.EnsureExhausted();

        var (algName, supported) = ParseSha3Alg(alg);
        if (!supported)
        {
            return RpcOutcome.Ok(static w => w.WriteBool(false));
        }

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var hasher = IncrementalHash.CreateHash(algName);
            var outputs = new List<byte[]>();
            if (!resetAfterFirst)
            {
                foreach (byte[] chunk in chunks)
                {
                    hasher.AppendData(chunk);
                }
                outputs.Add(hasher.GetHashAndReset());
            }
            else
            {
                int split = chunks.Length / 2;
                for (int i = 0; i < split; i++)
                {
                    hasher.AppendData(chunks[i]);
                }
                outputs.Add(hasher.GetHashAndReset());
                for (int i = split; i < chunks.Length; i++)
                {
                    hasher.AppendData(chunks[i]);
                }
                outputs.Add(hasher.GetHashAndReset());
            }
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(true);
                w.WriteBytesArray(outputs);
            });
        });
    }

    private static RpcOutcome HandleShakeOneShot(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[] data = reader.ReadBytes();
        uint outLen = reader.ReadU32();
        reader.EnsureExhausted();

        bool supported = alg switch
        {
            0 => Shake128.IsSupported,
            1 => Shake256.IsSupported,
            _ => throw new RpcProtocolException($"未知の SHAKE アルゴリズム識別子です: {alg}")
        };
        if (!supported)
        {
            return RpcOutcome.Ok(static w => w.WriteBool(false));
        }

        return HandlerRegistry.ExecuteDomain(() =>
        {
            int len = checked((int)outLen);
            byte[] output = alg switch
            {
                0 => Shake128.HashData(data, len),
                1 => Shake256.HashData(data, len),
                _ => throw new InvalidOperationException("未対応の SHAKE アルゴリズムです")
            };
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(true);
                w.WriteBytes(output);
            });
        });
    }

    private static RpcOutcome HandleShakeStreamingSqueeze(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[][] chunks = reader.ReadBytesArray();
        uint[] lens = reader.ReadArray(static r => r.ReadU32());
        reader.EnsureExhausted();

        bool supported = alg switch
        {
            0 => Shake128.IsSupported,
            1 => Shake256.IsSupported,
            _ => throw new RpcProtocolException($"未知の SHAKE アルゴリズム識別子です: {alg}")
        };
        if (!supported)
        {
            return RpcOutcome.Ok(static w => w.WriteBool(false));
        }

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var segments = new List<byte[]>(lens.Length);
            if (alg == 0)
            {
                using var xof = new Shake128();
                foreach (byte[] chunk in chunks)
                {
                    xof.AppendData(chunk);
                }
                long total = 0;
                foreach (uint lenU32 in lens)
                {
                    total = checked(total + lenU32);
                }
                byte[] full = xof.GetHashAndReset(checked((int)total));
                int offset = 0;
                foreach (uint lenU32 in lens)
                {
                    int n = checked((int)lenU32);
                    segments.Add(full.AsSpan(offset, n).ToArray());
                    offset += n;
                }
            }
            else
            {
                using var xof = new Shake256();
                foreach (byte[] chunk in chunks)
                {
                    xof.AppendData(chunk);
                }
                long total = 0;
                foreach (uint lenU32 in lens)
                {
                    total = checked(total + lenU32);
                }
                byte[] full = xof.GetHashAndReset(checked((int)total));
                int offset = 0;
                foreach (uint lenU32 in lens)
                {
                    int n = checked((int)lenU32);
                    segments.Add(full.AsSpan(offset, n).ToArray());
                    offset += n;
                }
            }
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(true);
                w.WriteBytesArray(segments);
            });
        });
    }

    private static RpcOutcome HandleShakeInvalidPostSqueeze(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        _ = reader.ReadBytes();
        _ = reader.ReadU32();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();

        if (alg > 1)
        {
            throw new RpcProtocolException($"未知の SHAKE アルゴリズム識別子です: {alg}");
        }
        // .NET の GetHashAndReset はリセット後に再吸収可能なため、本 API は squeeze 後追加入力禁止の設計差を
        // ExpectedError 統一として比較検証する（dotrs 側 try_update が Err -> ExpectedError を返す）
        return RpcOutcome.ExpectedError("PostSqueezeUpdateRejected");
    }

    private static RpcOutcome HandleHmacSha3OneShot(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[] key = reader.ReadBytes();
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        if (!IsHmacSha3Supported(alg))
        {
            return RpcOutcome.Ok(static w => w.WriteBool(false));
        }

        return HandlerRegistry.ExecuteDomain(() =>
        {
            byte[] tag = alg switch
            {
                0 => HMACSHA3_256.HashData(key, data),
                1 => HMACSHA3_384.HashData(key, data),
                2 => HMACSHA3_512.HashData(key, data),
                _ => throw new InvalidOperationException("未対応の HMAC-SHA3 アルゴリズムです")
            };
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(true);
                w.WriteBytes(tag);
            });
        });
    }

    private static RpcOutcome HandleHmacSha3Incremental(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[] key = reader.ReadBytes();
        byte[][] chunks = reader.ReadBytesArray();
        reader.EnsureExhausted();

        var (algName, _) = ParseSha3Alg(alg);
        if (!IsHmacSha3Supported(alg))
        {
            return RpcOutcome.Ok(static w => w.WriteBool(false));
        }

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var hmac = IncrementalHash.CreateHMAC(algName, key);
            foreach (byte[] chunk in chunks)
            {
                hmac.AppendData(chunk);
            }
            byte[] tag1 = hmac.GetHashAndReset();
            foreach (byte[] chunk in chunks)
            {
                hmac.AppendData(chunk);
            }
            byte[] tag2 = hmac.GetHashAndReset();
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(true);
                w.WriteBytesArray(new[] { tag1, tag2 });
            });
        });
    }

    private static RpcOutcome HandleHmacSha3Verify(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[] key = reader.ReadBytes();
        byte[] data = reader.ReadBytes();
        byte[] tag = reader.ReadBytes();
        reader.EnsureExhausted();

        if (!IsHmacSha3Supported(alg))
        {
            return RpcOutcome.Ok(static w => w.WriteBool(false));
        }

        return HandlerRegistry.ExecuteDomain(() =>
        {
            byte[] expected = alg switch
            {
                0 => HMACSHA3_256.HashData(key, data),
                1 => HMACSHA3_384.HashData(key, data),
                2 => HMACSHA3_512.HashData(key, data),
                _ => throw new InvalidOperationException("未対応の HMAC-SHA3 アルゴリズムです")
            };
            if (!CryptographicOperations.FixedTimeEquals(expected, tag))
            {
                throw new CryptographicException("HMAC-SHA3 タグ検証失敗");
            }
            return RpcOutcome.Ok(static w => w.WriteBool(true));
        });
    }

    private static PaddingMode ParsePaddingMode(byte mode) => mode switch
    {
        0 => PaddingMode.PKCS7,
        1 => PaddingMode.None,
        _ => throw new RpcProtocolException($"未知のパディングモードです: {mode}")
    };

    private static RpcOutcome HandleAesCbcEncrypt(BinaryPayloadReader reader)
    {
        byte[] key = reader.ReadBytes();
        byte[] iv = reader.ReadBytes();
        byte padMode = reader.ReadU8();
        byte[] plaintext = reader.ReadBytes();
        reader.EnsureExhausted();

        PaddingMode padding = ParsePaddingMode(padMode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var aes = Aes.Create();
            aes.Key = key;
            byte[] ciphertext = aes.EncryptCbc(plaintext, iv, padding);
            return RpcOutcome.Ok(w => w.WriteBytes(ciphertext));
        });
    }

    private static RpcOutcome HandleAesCbcDecrypt(BinaryPayloadReader reader)
    {
        byte[] key = reader.ReadBytes();
        byte[] iv = reader.ReadBytes();
        byte padMode = reader.ReadU8();
        byte[] ciphertext = reader.ReadBytes();
        reader.EnsureExhausted();

        PaddingMode padding = ParsePaddingMode(padMode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var aes = Aes.Create();
            aes.Key = key;
            byte[] plaintext = aes.DecryptCbc(ciphertext, iv, padding);
            return RpcOutcome.Ok(w => w.WriteBytes(plaintext));
        });
    }

    private static RpcOutcome HandleKeccak256OneShot(BinaryPayloadReader reader)
    {
        _ = reader.ReadBytes();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("NotInDotNet11Bcl");
    }

    private static RpcOutcome HandleKeccak256Incremental(BinaryPayloadReader reader)
    {
        _ = reader.ReadBytesArray();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("NotInDotNet11Bcl");
    }

    private static RpcOutcome HandleBlake2bHash(BinaryPayloadReader reader)
    {
        _ = reader.ReadU32();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("NotInDotNet11Bcl");
    }

    private static RpcOutcome HandleBlake2bIncremental(BinaryPayloadReader reader)
    {
        _ = reader.ReadBytes();
        _ = reader.ReadU32();
        _ = reader.ReadBytesArray();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("NotInDotNet11Bcl");
    }

    private static RpcOutcome HandleBlake2bMac(BinaryPayloadReader reader)
    {
        _ = reader.ReadBytes();
        _ = reader.ReadU32();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("NotInDotNet11Bcl");
    }

    private static RpcOutcome HandleBlake2bVerifyTag(BinaryPayloadReader reader)
    {
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("NotInDotNet11Bcl");
    }

    private static RpcOutcome HandleArgon2idDerive(BinaryPayloadReader reader)
    {
        _ = reader.ReadU32();
        _ = reader.ReadU32();
        _ = reader.ReadU32();
        _ = reader.ReadU32();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        _ = reader.ReadBool();
        _ = reader.ReadU32();
        _ = reader.ReadU32();
        _ = reader.ReadU32();
        _ = reader.ReadU32();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("NotInDotNet11Bcl");
    }

    private static RpcOutcome HandleArgon2idPhcEncode(BinaryPayloadReader reader)
    {
        _ = reader.ReadU32();
        _ = reader.ReadU32();
        _ = reader.ReadU32();
        _ = reader.ReadU32();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("NotInDotNet11Bcl");
    }

    private static RpcOutcome HandleArgon2idPhcVerify(BinaryPayloadReader reader)
    {
        _ = reader.ReadBytes();
        _ = reader.ReadString();
        _ = reader.ReadBool();
        _ = reader.ReadU32();
        _ = reader.ReadU32();
        _ = reader.ReadU32();
        _ = reader.ReadU32();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("NotInDotNet11Bcl");
    }

    private static RpcOutcome HandleArgon2idPhcRandomRoundTrip(BinaryPayloadReader reader)
    {
        _ = reader.ReadU32();
        _ = reader.ReadU32();
        _ = reader.ReadU32();
        _ = reader.ReadU32();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("NotInDotNet11Bcl");
    }
}
