#pragma warning disable SYSLIB5006
using System.Security.Cryptography;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// v1.3 ユニット conf-27（耐量子暗号 PQC：ML-DSA）の .NET 11 側ハンドラです。
/// </summary>
public sealed partial class Conf27_Pqc : IHandlerModule
{
    private static MLDsaAlgorithm ParseMLDsaAlg(byte alg) => alg switch
    {
        0 => MLDsaAlgorithm.MLDsa44,
        1 => MLDsaAlgorithm.MLDsa65,
        2 => MLDsaAlgorithm.MLDsa87,
        _ => throw new RpcProtocolException($"未知の ML-DSA アルゴリズム識別子です: {alg}")
    };

    private static MLDsa LoadMLDsaByFmt(MLDsaAlgorithm alg, byte fmt, byte[] data) => fmt switch
    {
        0 => MLDsa.ImportMLDsaPrivateSeed(alg, data),
        1 => MLDsa.ImportMLDsaPrivateKey(alg, data),
        2 => MLDsa.ImportPkcs8PrivateKey(data),
        3 => MLDsa.ImportMLDsaPublicKey(alg, data),
        4 => MLDsa.ImportSubjectPublicKeyInfo(data),
        _ => throw new RpcProtocolException($"未知の ML-DSA 鍵読み込み形式です: {fmt}")
    };

    private static RpcOutcome HandleMLDsaDeriveAndExport(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        byte[] seed = reader.ReadBytes();
        byte fmt = reader.ReadU8();
        reader.EnsureExhausted();

        MLDsaAlgorithm alg = ParseMLDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var dsa = MLDsa.ImportMLDsaPrivateSeed(alg, seed);
            byte[] output;
            switch (fmt)
            {
                case 0:
                    output = dsa.ExportMLDsaPublicKey();
                    break;
                case 1:
                    output = dsa.ExportMLDsaPrivateKey();
                    break;
                case 2:
                    output = dsa.ExportMLDsaPrivateSeed();
                    break;
                case 3:
                    output = dsa.ExportSubjectPublicKeyInfo();
                    break;
                case 4:
                    output = StrictUtf8.GetBytes(dsa.ExportSubjectPublicKeyInfoPem() + "\n");
                    break;
                case 5:
                    output = dsa.ExportPkcs8PrivateKey();
                    break;
                case 6:
                    output = StrictUtf8.GetBytes(dsa.ExportPkcs8PrivateKeyPem() + "\n");
                    break;
                case 7:
                {
                    byte[] sk = dsa.ExportMLDsaPrivateKey();
                    using var exp = MLDsa.ImportMLDsaPrivateKey(alg, sk);
                    output = exp.ExportPkcs8PrivateKey();
                    break;
                }
                case 8:
                {
                    byte[] sk = dsa.ExportMLDsaPrivateKey();
                    using var exp = MLDsa.ImportMLDsaPrivateKey(alg, sk);
                    output = StrictUtf8.GetBytes(exp.ExportPkcs8PrivateKeyPem() + "\n");
                    break;
                }
                default:
                    throw new RpcProtocolException($"未知の ML-DSA 出力形式です: {fmt}");
            }
            return RpcOutcome.Ok(w => w.WriteBytes(output));
        });
    }

    private static RpcOutcome HandleMLDsaImportAndInspect(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        bool checkAlg = reader.ReadBool();
        byte fmt = reader.ReadU8();
        byte action = reader.ReadU8();
        byte[] keyData = reader.ReadBytes();
        reader.EnsureExhausted();

        MLDsaAlgorithm alg = ParseMLDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using MLDsa dsa = fmt switch
            {
                0 => MLDsa.ImportMLDsaPublicKey(alg, keyData),
                1 => MLDsa.ImportMLDsaPrivateKey(alg, keyData),
                2 => MLDsa.ImportSubjectPublicKeyInfo(keyData),
                3 => ImportMLDsaSpkiPem(keyData),
                4 => MLDsa.ImportPkcs8PrivateKey(keyData),
                5 => ImportMLDsaPkcs8Pem(keyData),
                6 => ImportMLDsaAnyPem(keyData),
                _ => throw new RpcProtocolException($"未知の ML-DSA インポート形式です: {fmt}")
            };

            if (checkAlg && dsa.Algorithm != alg)
            {
                throw new CryptographicException("AlgorithmMismatch");
            }

            switch (action)
            {
                case 0:
                {
                    byte[] pk = dsa.ExportMLDsaPublicKey();
                    byte[] spki = dsa.ExportSubjectPublicKeyInfo();
                    return RpcOutcome.Ok(w =>
                    {
                        w.WriteBytes(pk);
                        w.WriteBytes(spki);
                    });
                }
                case 1:
                {
                    byte[] sk = dsa.ExportMLDsaPrivateKey();
                    return RpcOutcome.Ok(w => w.WriteBytes(sk));
                }
                case 2:
                {
                    byte[] seed = dsa.ExportMLDsaPrivateSeed();
                    return RpcOutcome.Ok(w => w.WriteBytes(seed));
                }
                case 3:
                {
                    byte[] p8 = dsa.ExportPkcs8PrivateKey();
                    return RpcOutcome.Ok(w => w.WriteBytes(p8));
                }
                default:
                    throw new RpcProtocolException($"未知の ML-DSA アクションです: {action}");
            }
        });
    }

    private static MLDsa ImportMLDsaSpkiPem(byte[] data)
    {
        string pem = StrictUtf8.GetString(data);
        EnsurePemLabel(pem, "PUBLIC KEY");
        return MLDsa.ImportFromPem(pem);
    }

    private static MLDsa ImportMLDsaPkcs8Pem(byte[] data)
    {
        string pem = StrictUtf8.GetString(data);
        EnsurePemLabel(pem, "PRIVATE KEY");
        return MLDsa.ImportFromPem(pem);
    }

    private static MLDsa ImportMLDsaAnyPem(byte[] data)
    {
        string pem = StrictUtf8.GetString(data);
        EnsurePemLabelAnyPqc(pem);
        return MLDsa.ImportFromPem(pem);
    }

    private static RpcOutcome HandleMLDsaProducePkcs8Both(BinaryPayloadReader reader)
    {
        _ = reader.ReadU8();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("DotrsProducerOnly");
    }

    private static RpcOutcome HandleMLDsaSignData(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        byte keyFmt = reader.ReadU8();
        byte[] keyData = reader.ReadBytes();
        byte[] data = reader.ReadBytes();
        byte[] context = reader.ReadBytes();
        reader.EnsureExhausted();

        MLDsaAlgorithm alg = ParseMLDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var dsa = LoadMLDsaByFmt(alg, keyFmt, keyData);
            if (dsa.Algorithm != alg)
            {
                throw new CryptographicException("AlgorithmMismatch");
            }
            byte[] sig = dsa.SignData(data, context);
            return RpcOutcome.Ok(w => w.WriteBytes(sig));
        });
    }

    private static RpcOutcome HandleMLDsaSignDeterministic(BinaryPayloadReader reader)
    {
        _ = reader.ReadU8();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("DeterministicNotInDotNet11");
    }

    private static RpcOutcome HandleMLDsaSignInternal(BinaryPayloadReader reader)
    {
        _ = reader.ReadU8();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("InternalSignNotInDotNet11");
    }

    private static RpcOutcome HandleMLDsaVerifyData(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        byte keyFmt = reader.ReadU8();
        byte[] keyData = reader.ReadBytes();
        byte[] data = reader.ReadBytes();
        byte[] context = reader.ReadBytes();
        byte[] sig = reader.ReadBytes();
        reader.EnsureExhausted();

        MLDsaAlgorithm alg = ParseMLDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using MLDsa dsa = keyFmt switch
            {
                0 => MLDsa.ImportMLDsaPublicKey(alg, keyData),
                1 => MLDsa.ImportSubjectPublicKeyInfo(keyData),
                _ => throw new RpcProtocolException($"未知の ML-DSA 検証鍵形式です: {keyFmt}")
            };
            if (dsa.Algorithm != alg)
            {
                throw new CryptographicException("AlgorithmMismatch");
            }
            bool ok = dsa.VerifyData(data, sig, context);
            return RpcOutcome.Ok(w => w.WriteBool(ok));
        });
    }

    private static RpcOutcome HandleMLDsaSignPreHash(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        byte keyFmt = reader.ReadU8();
        byte[] keyData = reader.ReadBytes();
        string hashOid = reader.ReadString();
        byte[] hash = reader.ReadBytes();
        byte[] context = reader.ReadBytes();
        reader.EnsureExhausted();

        MLDsaAlgorithm alg = ParseMLDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var dsa = LoadMLDsaByFmt(alg, keyFmt, keyData);
            if (dsa.Algorithm != alg)
            {
                throw new CryptographicException("AlgorithmMismatch");
            }
            byte[] sig = dsa.SignPreHash(hash, hashOid, context);
            return RpcOutcome.Ok(w => w.WriteBytes(sig));
        });
    }

    private static RpcOutcome HandleMLDsaSignPreHashDet(BinaryPayloadReader reader)
    {
        _ = reader.ReadU8();
        _ = reader.ReadBytes();
        _ = reader.ReadString();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("DeterministicNotInDotNet11");
    }

    private static RpcOutcome HandleMLDsaVerifyPreHash(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        byte keyFmt = reader.ReadU8();
        byte[] keyData = reader.ReadBytes();
        string hashOid = reader.ReadString();
        byte[] hash = reader.ReadBytes();
        byte[] context = reader.ReadBytes();
        byte[] sig = reader.ReadBytes();
        reader.EnsureExhausted();

        MLDsaAlgorithm alg = ParseMLDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using MLDsa dsa = keyFmt switch
            {
                0 => MLDsa.ImportMLDsaPublicKey(alg, keyData),
                1 => MLDsa.ImportSubjectPublicKeyInfo(keyData),
                _ => throw new RpcProtocolException($"未知の ML-DSA 検証鍵形式です: {keyFmt}")
            };
            if (dsa.Algorithm != alg)
            {
                throw new CryptographicException("AlgorithmMismatch");
            }
            bool ok = dsa.VerifyPreHash(hash, sig, hashOid, context);
            return RpcOutcome.Ok(w => w.WriteBool(ok));
        });
    }

    private static RpcOutcome HandleMLDsaSignMu(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        byte[] seed = reader.ReadBytes();
        byte[] mu = reader.ReadBytes();
        byte[]? rndOpt = reader.ReadOptionClass(static r => r.ReadBytes());
        reader.EnsureExhausted();

        if (rndOpt is not null)
        {
            return RpcOutcome.ExpectedError("DeterministicMuNotInDotNet11");
        }
        MLDsaAlgorithm alg = ParseMLDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var dsa = MLDsa.ImportMLDsaPrivateSeed(alg, seed);
            if (mu.Length != 64)
            {
                throw new CryptographicException("InvalidMuLength");
            }
            byte[] sig = dsa.SignMu(mu);
            return RpcOutcome.Ok(w => w.WriteBytes(sig));
        });
    }

    private static RpcOutcome HandleMLDsaProduceMuSigForMsg(BinaryPayloadReader reader)
    {
        _ = reader.ReadU8();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("DotrsProducerOnly");
    }

    private static RpcOutcome HandleMLDsaVerifyMu(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        byte[] spkiDer = reader.ReadBytes();
        byte[] mu = reader.ReadBytes();
        byte[] sig = reader.ReadBytes();
        reader.EnsureExhausted();

        MLDsaAlgorithm alg = ParseMLDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var dsa = MLDsa.ImportSubjectPublicKeyInfo(spkiDer);
            if (dsa.Algorithm != alg)
            {
                throw new CryptographicException("AlgorithmMismatch");
            }
            if (mu.Length != 64)
            {
                throw new CryptographicException("InvalidMuLength");
            }
            bool ok = dsa.VerifyMu(mu, sig);
            return RpcOutcome.Ok(w => w.WriteBool(ok));
        });
    }

    private static RpcOutcome HandleMLDsaLiveSmoke(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        reader.EnsureExhausted();

        MLDsaAlgorithm alg = ParseMLDsaAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var dsa = MLDsa.GenerateKey(alg);
            byte[] pk = dsa.ExportMLDsaPublicKey();
            byte[] msg = "dotrs-mldsa-live-smoke"u8.ToArray();
            byte[] ctx = "smoke"u8.ToArray();
            byte[] sig = dsa.SignData(msg, ctx);
            bool ok = dsa.VerifyData(msg, sig, ctx);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(ok);
                w.WriteU32((uint)pk.Length);
                w.WriteU32((uint)sig.Length);
            });
        });
    }
}
