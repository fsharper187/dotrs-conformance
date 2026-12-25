#pragma warning disable SYSLIB5006
using System.Security.Cryptography;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// v1.3 ユニット conf-27（耐量子暗号 PQC：SLH-DSA 全 12 セット）の .NET 11 側ハンドラです。
/// Windows CNG 等で SlhDsa.IsSupported == false の場合もスキップせず、実 API の例外応答を ExpectedError として返却します。
/// </summary>
public sealed partial class Conf27_Pqc : IHandlerModule
{
    private static SlhDsaAlgorithm ParseSlhDsaAlg(byte alg) => alg switch
    {
        0 => SlhDsaAlgorithm.SlhDsaSha2_128s,
        1 => SlhDsaAlgorithm.SlhDsaSha2_128f,
        2 => SlhDsaAlgorithm.SlhDsaSha2_192s,
        3 => SlhDsaAlgorithm.SlhDsaSha2_192f,
        4 => SlhDsaAlgorithm.SlhDsaSha2_256s,
        5 => SlhDsaAlgorithm.SlhDsaSha2_256f,
        6 => SlhDsaAlgorithm.SlhDsaShake128s,
        7 => SlhDsaAlgorithm.SlhDsaShake128f,
        8 => SlhDsaAlgorithm.SlhDsaShake192s,
        9 => SlhDsaAlgorithm.SlhDsaShake192f,
        10 => SlhDsaAlgorithm.SlhDsaShake256s,
        11 => SlhDsaAlgorithm.SlhDsaShake256f,
        _ => throw new RpcProtocolException($"未知の SLH-DSA アルゴリズム識別子です: {alg}")
    };

    private static RpcOutcome HandleSlhDsaKeyRoundTrip(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();

        _ = ParseSlhDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (!SlhDsa.IsSupported)
            {
                throw new PlatformNotSupportedException("SlhDsa is not supported on this platform.");
            }
            return RpcOutcome.ExpectedError("SeedDerivationNotInDotNet11");
        });
    }

    private static RpcOutcome HandleSlhDsaImportAndInspect(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        bool checkAlg = reader.ReadBool();
        byte fmt = reader.ReadU8();
        byte action = reader.ReadU8();
        byte[] keyData = reader.ReadBytes();
        reader.EnsureExhausted();

        SlhDsaAlgorithm alg = ParseSlhDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (fmt == 0 || action == 2)
            {
                if (!SlhDsa.IsSupported)
                {
                    throw new PlatformNotSupportedException("SlhDsa is not supported on this platform.");
                }
                return RpcOutcome.ExpectedError("SeedApiNotInDotNet11");
            }

            using SlhDsa slh = fmt switch
            {
                1 => SlhDsa.ImportSlhDsaPublicKey(alg, keyData),
                2 => SlhDsa.ImportSlhDsaPrivateKey(alg, keyData),
                3 => SlhDsa.ImportSubjectPublicKeyInfo(keyData),
                4 => ImportSlhDsaSpkiPem(keyData),
                5 => SlhDsa.ImportPkcs8PrivateKey(keyData),
                6 => ImportSlhDsaPkcs8Pem(keyData),
                7 => ImportSlhDsaAnyPem(keyData),
                _ => throw new RpcProtocolException($"未知の SLH-DSA インポート形式です: {fmt}")
            };

            if (checkAlg && slh.Algorithm != alg)
            {
                throw new CryptographicException("AlgorithmMismatch");
            }

            switch (action)
            {
                case 0:
                {
                    byte[] pk = slh.ExportSlhDsaPublicKey();
                    return RpcOutcome.Ok(w =>
                    {
                        w.WriteBytes(pk);
                        w.WriteBool(fmt is 2 or 5 or 6 or 7);
                    });
                }
                case 1:
                {
                    byte[] sk = slh.ExportSlhDsaPrivateKey();
                    return RpcOutcome.Ok(w => w.WriteBytes(sk));
                }
                case 3:
                {
                    byte[] pem = StrictUtf8.GetBytes(slh.ExportPkcs8PrivateKeyPem() + "\n");
                    return RpcOutcome.Ok(w => w.WriteBytes(pem));
                }
                default:
                    throw new RpcProtocolException($"未知の SLH-DSA アクションです: {action}");
            }
        });
    }

    private static SlhDsa ImportSlhDsaSpkiPem(byte[] data)
    {
        string pem = StrictUtf8.GetString(data);
        EnsurePemLabel(pem, "PUBLIC KEY");
        return SlhDsa.ImportFromPem(pem);
    }

    private static SlhDsa ImportSlhDsaPkcs8Pem(byte[] data)
    {
        string pem = StrictUtf8.GetString(data);
        EnsurePemLabel(pem, "PRIVATE KEY");
        return SlhDsa.ImportFromPem(pem);
    }

    private static SlhDsa ImportSlhDsaAnyPem(byte[] data)
    {
        string pem = StrictUtf8.GetString(data);
        EnsurePemLabelAnyPqc(pem);
        return SlhDsa.ImportFromPem(pem);
    }

    private static RpcOutcome HandleSlhDsaSignDetSuite(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        _ = reader.ReadOptionClass(static r => r.ReadBytes());
        reader.EnsureExhausted();

        _ = ParseSlhDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (!SlhDsa.IsSupported)
            {
                throw new PlatformNotSupportedException("SlhDsa is not supported on this platform.");
            }
            return RpcOutcome.ExpectedError("DeterministicSignNotInDotNet11");
        });
    }

    private static RpcOutcome HandleSlhDsaSignAndVerifyPreHash(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        _ = reader.ReadBytes();
        _ = reader.ReadString();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        _ = reader.ReadString();
        _ = reader.ReadBool();
        reader.EnsureExhausted();

        _ = ParseSlhDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (!SlhDsa.IsSupported)
            {
                throw new PlatformNotSupportedException("SlhDsa is not supported on this platform.");
            }
            return RpcOutcome.ExpectedError("SeedDerivationNotInDotNet11");
        });
    }

    private static RpcOutcome HandleSlhDsaSignData(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        byte keyFmt = reader.ReadU8();
        byte[] keyData = reader.ReadBytes();
        byte[] data = reader.ReadBytes();
        byte[] context = reader.ReadBytes();
        reader.EnsureExhausted();

        SlhDsaAlgorithm alg = ParseSlhDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using SlhDsa slh = keyFmt switch
            {
                0 => SlhDsa.ImportSlhDsaPublicKey(alg, keyData),
                1 => SlhDsa.ImportSlhDsaPrivateKey(alg, keyData),
                2 => SlhDsa.ImportPkcs8PrivateKey(keyData),
                _ => throw new RpcProtocolException($"未知の SLH-DSA 鍵形式です: {keyFmt}")
            };
            byte[] sig = slh.SignData(data, context);
            return RpcOutcome.Ok(w => w.WriteBytes(sig));
        });
    }

    private static RpcOutcome HandleSlhDsaVerifyData(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        byte keyFmt = reader.ReadU8();
        byte[] keyData = reader.ReadBytes();
        byte[] data = reader.ReadBytes();
        byte[] context = reader.ReadBytes();
        byte[] sig = reader.ReadBytes();
        reader.EnsureExhausted();

        SlhDsaAlgorithm alg = ParseSlhDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using SlhDsa slh = keyFmt switch
            {
                0 => SlhDsa.ImportSlhDsaPublicKey(alg, keyData),
                1 => SlhDsa.ImportSubjectPublicKeyInfo(keyData),
                _ => throw new RpcProtocolException($"未知の SLH-DSA 検証鍵形式です: {keyFmt}")
            };
            bool ok = slh.VerifyData(data, sig, context);
            return RpcOutcome.Ok(w => w.WriteBool(ok));
        });
    }

    private static RpcOutcome HandleSlhDsaSignInternal(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();

        _ = ParseSlhDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (!SlhDsa.IsSupported)
            {
                throw new PlatformNotSupportedException("SlhDsa is not supported on this platform.");
            }
            return RpcOutcome.ExpectedError("InternalSignNotInDotNet11");
        });
    }

    private static RpcOutcome HandleSlhDsaLiveHedgedSmoke(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        reader.EnsureExhausted();

        SlhDsaAlgorithm alg = ParseSlhDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var slh = SlhDsa.GenerateKey(alg);
            byte[] pk = slh.ExportSlhDsaPublicKey();
            byte[] msg = "dotrs-slhdsa-live-smoke"u8.ToArray();
            byte[] sig = slh.SignData(msg, Array.Empty<byte>());
            bool ok = slh.VerifyData(msg, sig, Array.Empty<byte>());
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(ok);
                w.WriteU32((uint)pk.Length);
                w.WriteU32((uint)sig.Length);
            });
        });
    }
}
