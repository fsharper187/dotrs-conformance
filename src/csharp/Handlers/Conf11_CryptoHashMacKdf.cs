using System.Security.Cryptography;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// フェーズ 2 ユニット conf-11（System.Security.Cryptography 前半：CSPRNG・ゼロ化・ハッシュ・MAC・KDF）の .NET 11 側ハンドラです。
/// </summary>
public sealed partial class Conf11_CryptoHashMacKdf : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Security.Cryptography.RandomNumberGenerator.FillBytes", HandleRngFillBytes);
        registry.Register("System.Security.Cryptography.RandomNumberGenerator.GetBytes", HandleRngGetBytes);
        registry.Register("System.Security.Cryptography.RandomNumberGenerator.GetU32Below", HandleRngGetU32Below);
        registry.Register("System.Security.Cryptography.CryptographicOperations.FixedTimeEquals", HandleFixedTimeEquals);
        registry.Register("System.Security.Cryptography.CryptographicOperations.ZeroMemory", HandleZeroMemory);
        registry.Register("System.Security.Cryptography.Hash.OneShot", HandleHashOneShot);
        registry.Register("System.Security.Cryptography.Hash.Incremental", HandleHashIncremental);
        registry.Register("System.Security.Cryptography.Hash.ResetAndClone", HandleHashResetAndClone);
        registry.Register("System.Security.Cryptography.Hmac.OneShot", HandleHmacOneShot);
        registry.Register("System.Security.Cryptography.Hmac.Incremental", HandleHmacIncremental);
        registry.Register("System.Security.Cryptography.Hmac.Verify", HandleHmacVerify);
        registry.Register("System.Security.Cryptography.Hkdf.Extract", HandleHkdfExtract);
        registry.Register("System.Security.Cryptography.Hkdf.Expand", HandleHkdfExpand);
        registry.Register("System.Security.Cryptography.Hkdf.DeriveKey", HandleHkdfDeriveKey);
        registry.Register("System.Security.Cryptography.Pbkdf2.Derive", HandlePbkdf2Derive);
    }

    private static HashAlgorithmName ParseHashAlg(byte alg) => alg switch
    {
        0 => HashAlgorithmName.SHA256,
        1 => HashAlgorithmName.SHA384,
        2 => HashAlgorithmName.SHA512,
        3 => HashAlgorithmName.SHA1,
        _ => throw new RpcProtocolException($"未知のハッシュアルゴリズム識別子です: {alg}")
    };

    private static RpcOutcome HandleRngFillBytes(BinaryPayloadReader reader)
    {
        uint len = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            int count = checked((int)len);
            byte[] buf1 = new byte[count];
            byte[] buf2 = new byte[count];
            RandomNumberGenerator.Fill(buf1);
            RandomNumberGenerator.Fill(buf2);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(buf1);
                w.WriteBytes(buf2);
            });
        });
    }

    private static RpcOutcome HandleRngGetBytes(BinaryPayloadReader reader)
    {
        uint len = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            int count = checked((int)len);
            byte[] buf1 = RandomNumberGenerator.GetBytes(count);
            byte[] buf2 = RandomNumberGenerator.GetBytes(count);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(buf1);
                w.WriteBytes(buf2);
            });
        });
    }

    private static RpcOutcome HandleRngGetU32Below(BinaryPayloadReader reader)
    {
        uint upper = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (upper > int.MaxValue)
            {
                throw new ArgumentOutOfRangeException(nameof(upper), "上限値が Int32.MaxValue を超過しています");
            }

            int value = RandomNumberGenerator.GetInt32((int)upper);
            return RpcOutcome.Ok(w => w.WriteU32(checked((uint)value)));
        });
    }

    private static RpcOutcome HandleFixedTimeEquals(BinaryPayloadReader reader)
    {
        byte[] a = reader.ReadBytes();
        byte[] b = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            bool equal = CryptographicOperations.FixedTimeEquals(a, b);
            return RpcOutcome.Ok(w => w.WriteBool(equal));
        });
    }

    private static RpcOutcome HandleZeroMemory(BinaryPayloadReader reader)
    {
        byte[] buf = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            CryptographicOperations.ZeroMemory(buf);
            return RpcOutcome.Ok(w => w.WriteBytes(buf));
        });
    }

    private static RpcOutcome HandleHashOneShot(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        HashAlgorithmName algName = ParseHashAlg(alg);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            byte[] digest = algName.Name switch
            {
                "SHA256" => SHA256.HashData(data),
                "SHA384" => SHA384.HashData(data),
                "SHA512" => SHA512.HashData(data),
                "SHA1" => SHA1.HashData(data),
                _ => throw new InvalidOperationException("未対応のハッシュアルゴリズムです")
            };
            return RpcOutcome.Ok(w => w.WriteBytes(digest));
        });
    }

    private static RpcOutcome HandleHashIncremental(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[][] chunks = reader.ReadBytesArray();
        bool resetAfterFirst = reader.ReadBool();
        reader.EnsureExhausted();

        HashAlgorithmName algName = ParseHashAlg(alg);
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

            return RpcOutcome.Ok(w => w.WriteBytesArray(outputs));
        });
    }

    private static RpcOutcome HandleHashResetAndClone(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[] dirty = reader.ReadBytes();
        byte[] prefix = reader.ReadBytes();
        byte[] suffixA = reader.ReadBytes();
        byte[] suffixB = reader.ReadBytes();
        reader.EnsureExhausted();

        HashAlgorithmName algName = ParseHashAlg(alg);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            _ = dirty;
            using var hReset = IncrementalHash.CreateHash(algName);
            hReset.AppendData(prefix);
            hReset.AppendData(suffixA);
            byte[] dReset = hReset.GetHashAndReset();

            using var hA = IncrementalHash.CreateHash(algName);
            hA.AppendData(prefix);
            hA.AppendData(suffixA);
            byte[] dA = hA.GetHashAndReset();

            using var hB = IncrementalHash.CreateHash(algName);
            hB.AppendData(prefix);
            hB.AppendData(suffixB);
            byte[] dB = hB.GetHashAndReset();

            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(dReset);
                w.WriteBytes(dA);
                w.WriteBytes(dB);
            });
        });
    }

    private static RpcOutcome HandleHmacOneShot(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[] key = reader.ReadBytes();
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        HashAlgorithmName algName = ParseHashAlg(alg);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            byte[] tag = algName.Name switch
            {
                "SHA256" => HMACSHA256.HashData(key, data),
                "SHA384" => HMACSHA384.HashData(key, data),
                "SHA512" => HMACSHA512.HashData(key, data),
                "SHA1" => HMACSHA1.HashData(key, data),
                _ => throw new InvalidOperationException("未対応の HMAC アルゴリズムです")
            };
            return RpcOutcome.Ok(w => w.WriteBytes(tag));
        });
    }

    private static RpcOutcome HandleHmacIncremental(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[] key = reader.ReadBytes();
        byte[][] chunks = reader.ReadBytesArray();
        byte[] dirty = reader.ReadBytes();
        reader.EnsureExhausted();

        HashAlgorithmName algName = ParseHashAlg(alg);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            _ = dirty;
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
                w.WriteBytes(tag1);
                w.WriteBytes(tag2);
            });
        });
    }

    private static RpcOutcome HandleHmacVerify(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[] key = reader.ReadBytes();
        byte[] data = reader.ReadBytes();
        byte[] tag = reader.ReadBytes();
        bool useStreaming = reader.ReadBool();
        reader.EnsureExhausted();

        HashAlgorithmName algName = ParseHashAlg(alg);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            byte[] expected;
            if (useStreaming)
            {
                using var hmac = IncrementalHash.CreateHMAC(algName, key);
                hmac.AppendData(data);
                expected = hmac.GetHashAndReset();
            }
            else
            {
                expected = algName.Name switch
                {
                    "SHA256" => HMACSHA256.HashData(key, data),
                    "SHA384" => HMACSHA384.HashData(key, data),
                    "SHA512" => HMACSHA512.HashData(key, data),
                    "SHA1" => HMACSHA1.HashData(key, data),
                    _ => throw new InvalidOperationException("未対応の HMAC アルゴリズムです")
                };
            }

            if (!CryptographicOperations.FixedTimeEquals(expected, tag))
            {
                throw new CryptographicException("HMAC タグの検証に失敗しました");
            }

            return RpcOutcome.Ok(static _ => { });
        });
    }

    private static RpcOutcome HandleHkdfExtract(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[]? salt = reader.ReadOptionClass(static r => r.ReadBytes());
        byte[] ikm = reader.ReadBytes();
        reader.EnsureExhausted();

        if (alg > 2)
        {
            throw new RpcProtocolException($"HKDF 未対応のアルゴリズム識別子です: {alg}");
        }

        HashAlgorithmName algName = ParseHashAlg(alg);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            byte[] prk = HKDF.Extract(algName, ikm, salt);
            return RpcOutcome.Ok(w => w.WriteBytes(prk));
        });
    }

    private static RpcOutcome HandleHkdfExpand(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[] prk = reader.ReadBytes();
        byte[] info = reader.ReadBytes();
        uint outLen = reader.ReadU32();
        reader.EnsureExhausted();

        if (alg > 2)
        {
            throw new RpcProtocolException($"HKDF 未対応のアルゴリズム識別子です: {alg}");
        }

        HashAlgorithmName algName = ParseHashAlg(alg);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            int len = checked((int)outLen);
            byte[] okm = new byte[len];
            HKDF.Expand(algName, prk, okm, info);
            return RpcOutcome.Ok(w => w.WriteBytes(okm));
        });
    }

    private static RpcOutcome HandleHkdfDeriveKey(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[]? salt = reader.ReadOptionClass(static r => r.ReadBytes());
        byte[] ikm = reader.ReadBytes();
        byte[] info = reader.ReadBytes();
        uint outLen = reader.ReadU32();
        reader.EnsureExhausted();

        if (alg > 2)
        {
            throw new RpcProtocolException($"HKDF 未対応のアルゴリズム識別子です: {alg}");
        }

        HashAlgorithmName algName = ParseHashAlg(alg);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            int len = checked((int)outLen);
            byte[] okm = new byte[len];
            ReadOnlySpan<byte> saltSpan = salt is null ? ReadOnlySpan<byte>.Empty : salt;
            HKDF.DeriveKey(algName, ikm, okm, saltSpan, info);
            return RpcOutcome.Ok(w => w.WriteBytes(okm));
        });
    }

    private static RpcOutcome HandlePbkdf2Derive(BinaryPayloadReader reader)
    {
        byte alg = reader.ReadU8();
        byte[] password = reader.ReadBytes();
        byte[] salt = reader.ReadBytes();
        uint iterations = reader.ReadU32();
        uint outLen = reader.ReadU32();
        reader.EnsureExhausted();

        HashAlgorithmName algName = ParseHashAlg(alg);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            int iter = checked((int)iterations);
            int len = checked((int)outLen);
            byte[] derived = new byte[len];
            Rfc2898DeriveBytes.Pbkdf2(password, salt, derived, iter, algName);
            return RpcOutcome.Ok(w => w.WriteBytes(derived));
        });
    }
}
