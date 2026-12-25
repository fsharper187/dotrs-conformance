#pragma warning disable SYSLIB5006
using System.Security.Cryptography;
using System.Text;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// v1.3 ユニット conf-27（耐量子暗号 PQC：Capabilities・ML-KEM）の .NET 11 側ハンドラです。
/// </summary>
public sealed partial class Conf27_Pqc : IHandlerModule
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static readonly (string Oid, int Len)[] PreHashOids =
    [
        ("2.16.840.1.101.3.4.2.1", 32),  // SHA-256
        ("2.16.840.1.101.3.4.2.2", 48),  // SHA-384
        ("2.16.840.1.101.3.4.2.3", 64),  // SHA-512
        ("2.16.840.1.101.3.4.2.8", 32),  // SHA3-256
        ("2.16.840.1.101.3.4.2.9", 48),  // SHA3-384
        ("2.16.840.1.101.3.4.2.10", 64), // SHA3-512
        ("2.16.840.1.101.3.4.2.11", 32), // SHAKE128
        ("2.16.840.1.101.3.4.2.12", 64), // SHAKE256
    ];

    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Security.Cryptography.Pqc.Capabilities", HandlePqcCapabilities);

        registry.Register("System.Security.Cryptography.MLKem.DeriveAndExport", HandleMLKemDeriveAndExport);
        registry.Register("System.Security.Cryptography.MLKem.ImportAndInspect", HandleMLKemImportAndInspect);
        registry.Register("System.Security.Cryptography.MLKem.ProducePkcs8Both", HandleMLKemProducePkcs8Both);
        registry.Register("System.Security.Cryptography.MLKem.ProduceEncapsulate", HandleMLKemProduceEncapsulate);
        registry.Register("System.Security.Cryptography.MLKem.ProduceEncapsulateDeterministic", HandleMLKemProduceEncapsulateDet);
        registry.Register("System.Security.Cryptography.MLKem.DecapsulateAndCompare", HandleMLKemDecapsulateAndCompare);
        registry.Register("System.Security.Cryptography.MLKem.DecapsulateRaw", HandleMLKemDecapsulateRaw);
        registry.Register("System.Security.Cryptography.MLKem.LiveSmoke", HandleMLKemLiveSmoke);

        registry.Register("System.Security.Cryptography.MLDsa.DeriveAndExport", HandleMLDsaDeriveAndExport);
        registry.Register("System.Security.Cryptography.MLDsa.ImportAndInspect", HandleMLDsaImportAndInspect);
        registry.Register("System.Security.Cryptography.MLDsa.ProducePkcs8Both", HandleMLDsaProducePkcs8Both);
        registry.Register("System.Security.Cryptography.MLDsa.SignData", HandleMLDsaSignData);
        registry.Register("System.Security.Cryptography.MLDsa.SignDeterministic", HandleMLDsaSignDeterministic);
        registry.Register("System.Security.Cryptography.MLDsa.SignInternal", HandleMLDsaSignInternal);
        registry.Register("System.Security.Cryptography.MLDsa.VerifyData", HandleMLDsaVerifyData);
        registry.Register("System.Security.Cryptography.MLDsa.SignPreHash", HandleMLDsaSignPreHash);
        registry.Register("System.Security.Cryptography.MLDsa.SignPreHashDeterministic", HandleMLDsaSignPreHashDet);
        registry.Register("System.Security.Cryptography.MLDsa.VerifyPreHash", HandleMLDsaVerifyPreHash);
        registry.Register("System.Security.Cryptography.MLDsa.SignMu", HandleMLDsaSignMu);
        registry.Register("System.Security.Cryptography.MLDsa.ProduceMuSignatureForMsg", HandleMLDsaProduceMuSigForMsg);
        registry.Register("System.Security.Cryptography.MLDsa.VerifyMu", HandleMLDsaVerifyMu);
        registry.Register("System.Security.Cryptography.MLDsa.LiveSmoke", HandleMLDsaLiveSmoke);

        registry.Register("System.Security.Cryptography.SlhDsa.KeyRoundTrip", HandleSlhDsaKeyRoundTrip);
        registry.Register("System.Security.Cryptography.SlhDsa.ImportAndInspect", HandleSlhDsaImportAndInspect);
        registry.Register("System.Security.Cryptography.SlhDsa.SignDeterministicSuite", HandleSlhDsaSignDetSuite);
        registry.Register("System.Security.Cryptography.SlhDsa.SignAndVerifyPreHash", HandleSlhDsaSignAndVerifyPreHash);
        registry.Register("System.Security.Cryptography.SlhDsa.SignData", HandleSlhDsaSignData);
        registry.Register("System.Security.Cryptography.SlhDsa.VerifyData", HandleSlhDsaVerifyData);
        registry.Register("System.Security.Cryptography.SlhDsa.SignInternal", HandleSlhDsaSignInternal);
        registry.Register("System.Security.Cryptography.SlhDsa.LiveHedgedSmoke", HandleSlhDsaLiveHedgedSmoke);
    }

    private static void EnsurePemLabel(string pem, string expectedLabel)
    {
        if (!PemEncoding.TryFind(pem, out PemFields fields))
        {
            throw new CryptographicException("InvalidPem");
        }
        ReadOnlySpan<char> actual = pem.AsSpan(fields.Label);
        if (!actual.Equals(expectedLabel, StringComparison.Ordinal))
        {
            throw new CryptographicException("PemLabelMismatch");
        }
        if (!pem.AsSpan(0, fields.Location.Start.Value).Trim().IsEmpty)
        {
            throw new CryptographicException("PemLeadingJunk");
        }
        if (!pem.AsSpan(fields.Location.End.Value).Trim().IsEmpty)
        {
            throw new CryptographicException("PemTrailingJunk");
        }
    }

    private static void EnsurePemLabelAnyPqc(string pem)
    {
        if (!PemEncoding.TryFind(pem, out PemFields fields))
        {
            throw new CryptographicException("InvalidPem");
        }
        ReadOnlySpan<char> actual = pem.AsSpan(fields.Label);
        if (!actual.Equals("PUBLIC KEY", StringComparison.Ordinal)
            && !actual.Equals("PRIVATE KEY", StringComparison.Ordinal))
        {
            throw new CryptographicException("PemLabelUnsupported");
        }
        if (!pem.AsSpan(0, fields.Location.Start.Value).Trim().IsEmpty)
        {
            throw new CryptographicException("PemLeadingJunk");
        }
        if (!pem.AsSpan(fields.Location.End.Value).Trim().IsEmpty)
        {
            throw new CryptographicException("PemTrailingJunk");
        }
    }

    private static RpcOutcome HandlePqcCapabilities(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        bool mlkemOk = MLKem.IsSupported;
        bool mldsaOk = MLDsa.IsSupported;
        bool mldsaMuOk = false;
        var preHashFlags = new bool[PreHashOids.Length];

        if (mldsaOk)
        {
            byte[] seed = new byte[32];
            for (int i = 0; i < seed.Length; i++)
            {
                seed[i] = (byte)(i + 1);
            }
            using var dsa = MLDsa.ImportMLDsaPrivateSeed(MLDsaAlgorithm.MLDsa44, seed);
            try
            {
                byte[] mu = new byte[64];
                byte[] sig = dsa.SignMu(mu);
                mldsaMuOk = dsa.VerifyMu(mu, sig);
            }
            catch (PlatformNotSupportedException)
            {
                mldsaMuOk = false;
            }
            catch (CryptographicException)
            {
                mldsaMuOk = false;
            }

            for (int i = 0; i < PreHashOids.Length; i++)
            {
                var (oid, len) = PreHashOids[i];
                try
                {
                    byte[] digest = new byte[len];
                    byte[] sig = dsa.SignPreHash(digest, oid, Array.Empty<byte>());
                    preHashFlags[i] = dsa.VerifyPreHash(digest, sig, oid, Array.Empty<byte>());
                }
                catch (PlatformNotSupportedException)
                {
                    preHashFlags[i] = false;
                }
                catch (CryptographicException)
                {
                    preHashFlags[i] = false;
                }
            }
        }

        bool slhdsaOk = SlhDsa.IsSupported;

        return RpcOutcome.Ok(w =>
        {
            w.WriteBool(mlkemOk);
            w.WriteBool(mldsaOk);
            w.WriteBool(mldsaMuOk);
            foreach (bool flag in preHashFlags)
            {
                w.WriteBool(flag);
            }
            w.WriteBool(slhdsaOk);
        });
    }

    private static MLKemAlgorithm ParseMLKemAlg(byte alg) => alg switch
    {
        0 => MLKemAlgorithm.MLKem512,
        1 => MLKemAlgorithm.MLKem768,
        2 => MLKemAlgorithm.MLKem1024,
        _ => throw new RpcProtocolException($"未知の ML-KEM アルゴリズム識別子です: {alg}")
    };

    private static MLKem LoadMLKemByFmt(MLKemAlgorithm alg, byte fmt, byte[] data) => fmt switch
    {
        0 => MLKem.ImportPrivateSeed(alg, data),
        1 => MLKem.ImportDecapsulationKey(alg, data),
        2 => MLKem.ImportPkcs8PrivateKey(data),
        3 => MLKem.ImportEncapsulationKey(alg, data),
        _ => throw new RpcProtocolException($"未知の ML-KEM 鍵読み込み形式です: {fmt}")
    };

    private static RpcOutcome HandleMLKemDeriveAndExport(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        byte[] seed = reader.ReadBytes();
        byte fmt = reader.ReadU8();
        reader.EnsureExhausted();

        MLKemAlgorithm alg = ParseMLKemAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var kem = MLKem.ImportPrivateSeed(alg, seed);
            byte[] output;
            switch (fmt)
            {
                case 0:
                    output = kem.ExportEncapsulationKey();
                    break;
                case 1:
                    output = kem.ExportDecapsulationKey();
                    break;
                case 2:
                    output = kem.ExportPrivateSeed();
                    break;
                case 3:
                    output = kem.ExportSubjectPublicKeyInfo();
                    break;
                case 4:
                    output = StrictUtf8.GetBytes(kem.ExportSubjectPublicKeyInfoPem() + "\n");
                    break;
                case 5:
                    output = kem.ExportPkcs8PrivateKey();
                    break;
                case 6:
                    output = StrictUtf8.GetBytes(kem.ExportPkcs8PrivateKeyPem() + "\n");
                    break;
                case 7:
                {
                    byte[] dk = kem.ExportDecapsulationKey();
                    using var exp = MLKem.ImportDecapsulationKey(alg, dk);
                    output = exp.ExportPkcs8PrivateKey();
                    break;
                }
                case 8:
                {
                    byte[] dk = kem.ExportDecapsulationKey();
                    using var exp = MLKem.ImportDecapsulationKey(alg, dk);
                    output = StrictUtf8.GetBytes(exp.ExportPkcs8PrivateKeyPem() + "\n");
                    break;
                }
                default:
                    throw new RpcProtocolException($"未知の ML-KEM 出力形式です: {fmt}");
            }
            return RpcOutcome.Ok(w => w.WriteBytes(output));
        });
    }

    private static RpcOutcome HandleMLKemImportAndInspect(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        bool checkAlg = reader.ReadBool();
        byte fmt = reader.ReadU8();
        byte action = reader.ReadU8();
        byte[] keyData = reader.ReadBytes();
        reader.EnsureExhausted();

        MLKemAlgorithm alg = ParseMLKemAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using MLKem kem = fmt switch
            {
                0 => MLKem.ImportEncapsulationKey(alg, keyData),
                1 => MLKem.ImportDecapsulationKey(alg, keyData),
                2 => MLKem.ImportSubjectPublicKeyInfo(keyData),
                3 => ImportMLKemSpkiPem(keyData),
                4 => MLKem.ImportPkcs8PrivateKey(keyData),
                5 => ImportMLKemPkcs8Pem(keyData),
                6 => ImportMLKemAnyPem(keyData),
                _ => throw new RpcProtocolException($"未知の ML-KEM インポート形式です: {fmt}")
            };

            if (checkAlg && kem.Algorithm != alg)
            {
                throw new CryptographicException("AlgorithmMismatch");
            }

            switch (action)
            {
                case 0:
                {
                    byte[] ek = kem.ExportEncapsulationKey();
                    byte[] spki = kem.ExportSubjectPublicKeyInfo();
                    return RpcOutcome.Ok(w =>
                    {
                        w.WriteBytes(ek);
                        w.WriteBytes(spki);
                    });
                }
                case 1:
                {
                    byte[] dk = kem.ExportDecapsulationKey();
                    return RpcOutcome.Ok(w => w.WriteBytes(dk));
                }
                case 2:
                {
                    byte[] seed = kem.ExportPrivateSeed();
                    return RpcOutcome.Ok(w => w.WriteBytes(seed));
                }
                case 3:
                {
                    byte[] p8 = kem.ExportPkcs8PrivateKey();
                    return RpcOutcome.Ok(w => w.WriteBytes(p8));
                }
                default:
                    throw new RpcProtocolException($"未知の ML-KEM アクションです: {action}");
            }
        });
    }

    private static MLKem ImportMLKemSpkiPem(byte[] data)
    {
        string pem = StrictUtf8.GetString(data);
        EnsurePemLabel(pem, "PUBLIC KEY");
        return MLKem.ImportFromPem(pem);
    }

    private static MLKem ImportMLKemPkcs8Pem(byte[] data)
    {
        string pem = StrictUtf8.GetString(data);
        EnsurePemLabel(pem, "PRIVATE KEY");
        return MLKem.ImportFromPem(pem);
    }

    private static MLKem ImportMLKemAnyPem(byte[] data)
    {
        string pem = StrictUtf8.GetString(data);
        EnsurePemLabelAnyPqc(pem);
        return MLKem.ImportFromPem(pem);
    }

    private static RpcOutcome HandleMLKemProducePkcs8Both(BinaryPayloadReader reader)
    {
        _ = reader.ReadU8();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("DotrsProducerOnly");
    }

    private static RpcOutcome HandleMLKemProduceEncapsulate(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        byte[] ek = reader.ReadBytes();
        reader.EnsureExhausted();

        MLKemAlgorithm alg = ParseMLKemAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var kem = MLKem.ImportEncapsulationKey(alg, ek);
            kem.Encapsulate(out byte[] ct, out byte[] ss);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(ct);
                w.WriteBytes(ss);
            });
        });
    }

    private static RpcOutcome HandleMLKemProduceEncapsulateDet(BinaryPayloadReader reader)
    {
        _ = reader.ReadU8();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        _ = reader.ReadU8();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("DotrsProducerOnly");
    }

    private static RpcOutcome HandleMLKemDecapsulateAndCompare(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        byte keyFmt = reader.ReadU8();
        byte[] keyData = reader.ReadBytes();
        byte[] ct = reader.ReadBytes();
        byte[] refSs = reader.ReadBytes();
        reader.EnsureExhausted();

        MLKemAlgorithm alg = ParseMLKemAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var kem = LoadMLKemByFmt(alg, keyFmt, keyData);
            if (kem.Algorithm != alg)
            {
                throw new CryptographicException("AlgorithmMismatch");
            }
            byte[] decSs = kem.Decapsulate(ct);
            bool eq = CryptographicOperations.FixedTimeEquals(decSs, refSs);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(decSs);
                w.WriteBool(eq);
            });
        });
    }

    private static RpcOutcome HandleMLKemDecapsulateRaw(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        byte keyFmt = reader.ReadU8();
        byte[] keyData = reader.ReadBytes();
        byte[] ct = reader.ReadBytes();
        reader.EnsureExhausted();

        MLKemAlgorithm alg = ParseMLKemAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var kem = LoadMLKemByFmt(alg, keyFmt, keyData);
            if (kem.Algorithm != alg)
            {
                throw new CryptographicException("AlgorithmMismatch");
            }
            byte[] decSs = kem.Decapsulate(ct);
            return RpcOutcome.Ok(w => w.WriteBytes(decSs));
        });
    }

    private static RpcOutcome HandleMLKemLiveSmoke(BinaryPayloadReader reader)
    {
        byte algCode = reader.ReadU8();
        reader.EnsureExhausted();

        MLKemAlgorithm alg = ParseMLKemAlg(algCode);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var kem = MLKem.GenerateKey(alg);
            byte[] ek = kem.ExportEncapsulationKey();
            kem.Encapsulate(out byte[] ct, out byte[] ss1);
            byte[] ss2 = kem.Decapsulate(ct);
            bool ok = CryptographicOperations.FixedTimeEquals(ss1, ss2);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(ok);
                w.WriteU32((uint)ek.Length);
                w.WriteU32((uint)ct.Length);
                w.WriteU32((uint)ss1.Length);
            });
        });
    }
}
