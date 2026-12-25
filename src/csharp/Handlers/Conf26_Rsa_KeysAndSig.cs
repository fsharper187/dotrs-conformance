using System.Security.Cryptography;
using System.Text;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// v1.3 ユニット conf-26（RSA 鍵形式・RSAParameters・署名/検証・SHA-3 対応プローブ）の .NET 11 側ハンドラです。
/// </summary>
public sealed partial class Conf26_Rsa : IHandlerModule
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Security.Cryptography.Rsa.Sha3Capabilities", HandleSha3Capabilities);
        registry.Register("System.Security.Cryptography.Rsa.ExportKeyFormat", HandleExportKeyFormat);
        registry.Register("System.Security.Cryptography.Rsa.ImportKeyAndReexport", HandleImportKeyAndReexport);
        registry.Register("System.Security.Cryptography.Rsa.ExportParameters", HandleExportParameters);
        registry.Register("System.Security.Cryptography.Rsa.ImportParameters", HandleImportParameters);
        registry.Register("System.Security.Cryptography.Rsa.InvalidKeyBoundary", HandleInvalidKeyBoundary);
        registry.Register("System.Security.Cryptography.Rsa.SignData", HandleSignData);
        registry.Register("System.Security.Cryptography.Rsa.SignHash", HandleSignHash);
        registry.Register("System.Security.Cryptography.Rsa.VerifyData", HandleVerifyData);
        registry.Register("System.Security.Cryptography.Rsa.VerifyHash", HandleVerifyHash);
        registry.Register("System.Security.Cryptography.Rsa.SignPssDeterministic", HandleSignPssDeterministic);

        registry.Register("System.Security.Cryptography.Rsa.Encrypt", HandleEncrypt);
        registry.Register("System.Security.Cryptography.Rsa.Decrypt", HandleDecrypt);
        registry.Register("System.Security.Cryptography.Rsa.EncryptOaepDeterministic", HandleEncryptOaepDeterministic);
        registry.Register("System.Security.Cryptography.Rsa.LiveGenerateSmoke", HandleLiveGenerateSmoke);
    }

    private static (HashAlgorithmName Name, bool IsSha3) ParseHashAlg(byte alg) => alg switch
    {
        0 => (HashAlgorithmName.SHA1, false),
        1 => (HashAlgorithmName.SHA256, false),
        2 => (HashAlgorithmName.SHA384, false),
        3 => (HashAlgorithmName.SHA512, false),
        4 => (HashAlgorithmName.SHA3_256, true),
        5 => (HashAlgorithmName.SHA3_384, true),
        6 => (HashAlgorithmName.SHA3_512, true),
        _ => throw new RpcProtocolException($"未知の RSA ハッシュ識別子です: {alg}")
    };

    private static RSASignaturePadding ParseSigPadding(byte pad) => pad switch
    {
        0 => RSASignaturePadding.Pkcs1,
        1 => RSASignaturePadding.Pss,
        _ => throw new RpcProtocolException($"未知の RSA 署名パディング識別子です: {pad}")
    };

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

    private static void EnsurePemLabelAnyRsa(string pem)
    {
        if (!PemEncoding.TryFind(pem, out PemFields fields))
        {
            throw new CryptographicException("InvalidPem");
        }
        ReadOnlySpan<char> actual = pem.AsSpan(fields.Label);
        if (!actual.Equals("RSA PUBLIC KEY", StringComparison.Ordinal)
            && !actual.Equals("PUBLIC KEY", StringComparison.Ordinal)
            && !actual.Equals("RSA PRIVATE KEY", StringComparison.Ordinal)
            && !actual.Equals("PRIVATE KEY", StringComparison.Ordinal))
        {
            throw new CryptographicException("PemLabelUnsupported");
        }
    }

    private static RpcOutcome HandleSha3Capabilities(BinaryPayloadReader reader)
    {
        byte[] pkcs8 = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(pkcs8, out int read);
            if (read != pkcs8.Length)
            {
                throw new CryptographicException("TrailingDerData");
            }
            byte[] probe = Encoding.UTF8.GetBytes("dotrs-rsa-sha3-cap");
            var flags = new List<bool>(9);
            foreach (var alg in new[] { HashAlgorithmName.SHA3_256, HashAlgorithmName.SHA3_384, HashAlgorithmName.SHA3_512 })
            {
                bool p1 = false;
                bool pss = false;
                bool oaep = false;
                try
                {
                    byte[] s = rsa.SignData(probe, alg, RSASignaturePadding.Pkcs1);
                    p1 = rsa.VerifyData(probe, s, alg, RSASignaturePadding.Pkcs1);
                }
                catch { }
                try
                {
                    byte[] s = rsa.SignData(probe, alg, RSASignaturePadding.Pss);
                    pss = rsa.VerifyData(probe, s, alg, RSASignaturePadding.Pss);
                }
                catch { }
                try
                {
                    byte[] c = rsa.Encrypt(probe, RSAEncryptionPadding.CreateOaep(alg));
                    oaep = rsa.Decrypt(c, RSAEncryptionPadding.CreateOaep(alg)).AsSpan().SequenceEqual(probe);
                }
                catch { }
                flags.Add(p1);
                flags.Add(pss);
                flags.Add(oaep);
            }
            return RpcOutcome.Ok(w =>
            {
                foreach (bool f in flags)
                {
                    w.WriteBool(f);
                }
            });
        });
    }

    private static RpcOutcome HandleExportKeyFormat(BinaryPayloadReader reader)
    {
        byte[] pkcs8 = reader.ReadBytes();
        byte fmt = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(pkcs8, out int read);
            if (read != pkcs8.Length)
            {
                throw new CryptographicException("TrailingDerData");
            }
            byte[] output = fmt switch
            {
                0 => rsa.ExportRSAPublicKey(),
                1 => StrictUtf8.GetBytes(rsa.ExportRSAPublicKeyPem() + "\n"),
                2 => rsa.ExportSubjectPublicKeyInfo(),
                3 => StrictUtf8.GetBytes(rsa.ExportSubjectPublicKeyInfoPem() + "\n"),
                4 => rsa.ExportRSAPrivateKey(),
                5 => StrictUtf8.GetBytes(rsa.ExportRSAPrivateKeyPem() + "\n"),
                6 => rsa.ExportPkcs8PrivateKey(),
                7 => StrictUtf8.GetBytes(rsa.ExportPkcs8PrivateKeyPem() + "\n"),
                _ => throw new RpcProtocolException($"未知の鍵形式識別子です: {fmt}")
            };
            return RpcOutcome.Ok(w => w.WriteBytes(output));
        });
    }

    private static RpcOutcome HandleImportKeyAndReexport(BinaryPayloadReader reader)
    {
        byte fmt = reader.ReadU8();
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var rsa = RSA.Create();
            bool hasPrivate;
            switch (fmt)
            {
                case 0:
                    rsa.ImportRSAPublicKey(data, out int r0);
                    if (r0 != data.Length) throw new CryptographicException("TrailingDerData");
                    hasPrivate = false;
                    break;
                case 1:
                {
                    string pem = StrictUtf8.GetString(data);
                    EnsurePemLabel(pem, "RSA PUBLIC KEY");
                    rsa.ImportFromPem(pem);
                    hasPrivate = false;
                    break;
                }
                case 2:
                    rsa.ImportSubjectPublicKeyInfo(data, out int r2);
                    if (r2 != data.Length) throw new CryptographicException("TrailingDerData");
                    hasPrivate = false;
                    break;
                case 3:
                {
                    string pem = StrictUtf8.GetString(data);
                    EnsurePemLabel(pem, "PUBLIC KEY");
                    rsa.ImportFromPem(pem);
                    hasPrivate = false;
                    break;
                }
                case 4:
                    rsa.ImportRSAPrivateKey(data, out int r4);
                    if (r4 != data.Length) throw new CryptographicException("TrailingDerData");
                    hasPrivate = true;
                    break;
                case 5:
                {
                    string pem = StrictUtf8.GetString(data);
                    EnsurePemLabel(pem, "RSA PRIVATE KEY");
                    rsa.ImportFromPem(pem);
                    hasPrivate = true;
                    break;
                }
                case 6:
                    rsa.ImportPkcs8PrivateKey(data, out int r6);
                    if (r6 != data.Length) throw new CryptographicException("TrailingDerData");
                    hasPrivate = true;
                    break;
                case 7:
                {
                    string pem = StrictUtf8.GetString(data);
                    EnsurePemLabel(pem, "PRIVATE KEY");
                    rsa.ImportFromPem(pem);
                    hasPrivate = true;
                    break;
                }
                case 8:
                {
                    string pem = StrictUtf8.GetString(data);
                    EnsurePemLabelAnyRsa(pem);
                    rsa.ImportFromPem(pem);
                    hasPrivate = pem.Contains("PRIVATE KEY", StringComparison.Ordinal);
                    break;
                }
                default:
                    throw new RpcProtocolException($"未知の鍵インポート形式です: {fmt}");
            }

            byte[] spki = rsa.ExportSubjectPublicKeyInfo();
            byte[]? pkcs8 = hasPrivate ? rsa.ExportPkcs8PrivateKey() : null;
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(hasPrivate);
                w.WriteBytes(spki);
                w.WriteOptionClass(pkcs8, static (lw, b) => lw.WriteBytes(b));
            });
        });
    }

    private static RpcOutcome HandleExportParameters(BinaryPayloadReader reader)
    {
        bool isPrivateSource = reader.ReadBool();
        byte[] keyDer = reader.ReadBytes();
        bool includePrivate = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var rsa = RSA.Create();
            if (isPrivateSource)
            {
                rsa.ImportPkcs8PrivateKey(keyDer, out _);
            }
            else
            {
                rsa.ImportSubjectPublicKeyInfo(keyDer, out _);
            }
            RSAParameters p = rsa.ExportParameters(includePrivate);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(p.Modulus ?? []);
                w.WriteBytes(p.Exponent ?? []);
                w.WriteOptionClass(p.D, static (lw, b) => lw.WriteBytes(b));
                w.WriteOptionClass(p.P, static (lw, b) => lw.WriteBytes(b));
                w.WriteOptionClass(p.Q, static (lw, b) => lw.WriteBytes(b));
                w.WriteOptionClass(p.DP, static (lw, b) => lw.WriteBytes(b));
                w.WriteOptionClass(p.DQ, static (lw, b) => lw.WriteBytes(b));
                w.WriteOptionClass(p.InverseQ, static (lw, b) => lw.WriteBytes(b));
            });
        });
    }

    private static RpcOutcome HandleImportParameters(BinaryPayloadReader reader)
    {
        byte[] modulus = reader.ReadBytes();
        byte[] exponent = reader.ReadBytes();
        byte[]? d = reader.ReadOptionClass(static r => r.ReadBytes());
        byte[]? p = reader.ReadOptionClass(static r => r.ReadBytes());
        byte[]? q = reader.ReadOptionClass(static r => r.ReadBytes());
        byte[]? dp = reader.ReadOptionClass(static r => r.ReadBytes());
        byte[]? dq = reader.ReadOptionClass(static r => r.ReadBytes());
        byte[]? iq = reader.ReadOptionClass(static r => r.ReadBytes());
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var rp = new RSAParameters
            {
                Modulus = modulus,
                Exponent = exponent,
                D = d,
                P = p,
                Q = q,
                DP = dp,
                DQ = dq,
                InverseQ = iq
            };
            using var rsa = RSA.Create();
            rsa.ImportParameters(rp);
            byte[] spki = rsa.ExportSubjectPublicKeyInfo();
            bool hasPriv = d is not null;
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(hasPriv);
                w.WriteBytes(spki);
            });
        });
    }

    private static RpcOutcome HandleInvalidKeyBoundary(BinaryPayloadReader reader)
    {
        byte kind = reader.ReadU8();
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var rsa = RSA.Create();
            switch (kind)
            {
                case 0:
                    // 1024-bit 鍵生成（dotrs は安全境界として拒否、.NET は許可可能）
                    using (var r = RSA.Create(1024))
                    {
                        return RpcOutcome.Ok(w => w.WriteI32(r.KeySize));
                    }
                case 1:
                    // d 単独 RSAParameters（CRT なし：dotrs は受理、Windows CNG 等は拒否し得る）
                    rsa.ImportPkcs8PrivateKey(data, out _);
                    var full = rsa.ExportParameters(true);
                    var dOnly = new RSAParameters
                    {
                        Modulus = full.Modulus,
                        Exponent = full.Exponent,
                        D = full.D
                    };
                    using (var r = RSA.Create())
                    {
                        r.ImportParameters(dOnly);
                        return RpcOutcome.Ok(w => w.WriteBool(true));
                    }
                default:
                    throw new RpcProtocolException($"未知の境界検証識別子です: {kind}");
            }
        });
    }

    private static RpcOutcome HandleSignData(BinaryPayloadReader reader)
    {
        byte[] keyDer = reader.ReadBytes();
        bool isPrivate = reader.ReadBool();
        byte hashAlg = reader.ReadU8();
        byte pad = reader.ReadU8();
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        var (algName, isSha3) = ParseHashAlg(hashAlg);
        RSASignaturePadding sigPad = ParseSigPadding(pad);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var rsa = RSA.Create();
            if (isPrivate) rsa.ImportPkcs8PrivateKey(keyDer, out _);
            else rsa.ImportSubjectPublicKeyInfo(keyDer, out _);
            byte[] sig;
            try
            {
                sig = rsa.SignData(data, algName, sigPad);
            }
            catch (CryptographicException) when (isSha3 && isPrivate)
            {
                return RpcOutcome.ExpectedError("Sha3NotSupported");
            }
            catch (PlatformNotSupportedException) when (isSha3 && isPrivate)
            {
                return RpcOutcome.ExpectedError("Sha3NotSupported");
            }
            return RpcOutcome.Ok(w => w.WriteBytes(sig));
        });
    }

    private static RpcOutcome HandleSignHash(BinaryPayloadReader reader)
    {
        byte[] keyDer = reader.ReadBytes();
        bool isPrivate = reader.ReadBool();
        byte hashAlg = reader.ReadU8();
        byte pad = reader.ReadU8();
        byte[] hash = reader.ReadBytes();
        reader.EnsureExhausted();

        var (algName, isSha3) = ParseHashAlg(hashAlg);
        RSASignaturePadding sigPad = ParseSigPadding(pad);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var rsa = RSA.Create();
            if (isPrivate) rsa.ImportPkcs8PrivateKey(keyDer, out _);
            else rsa.ImportSubjectPublicKeyInfo(keyDer, out _);
            byte[] sig;
            try
            {
                sig = rsa.SignHash(hash, algName, sigPad);
            }
            catch (CryptographicException) when (isSha3 && isPrivate && hash.Length == ExpectedHashLen(hashAlg))
            {
                return RpcOutcome.ExpectedError("Sha3NotSupported");
            }
            catch (PlatformNotSupportedException) when (isSha3 && isPrivate && hash.Length == ExpectedHashLen(hashAlg))
            {
                return RpcOutcome.ExpectedError("Sha3NotSupported");
            }
            return RpcOutcome.Ok(w => w.WriteBytes(sig));
        });
    }

    private static RpcOutcome HandleVerifyData(BinaryPayloadReader reader)
    {
        byte[] spkiDer = reader.ReadBytes();
        byte hashAlg = reader.ReadU8();
        byte pad = reader.ReadU8();
        byte[] data = reader.ReadBytes();
        byte[] sig = reader.ReadBytes();
        reader.EnsureExhausted();

        var (algName, isSha3) = ParseHashAlg(hashAlg);
        RSASignaturePadding sigPad = ParseSigPadding(pad);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(spkiDer, out _);
            bool ok;
            try
            {
                ok = rsa.VerifyData(data, sig, algName, sigPad);
            }
            catch (PlatformNotSupportedException) when (isSha3)
            {
                return RpcOutcome.ExpectedError("Sha3NotSupported");
            }
            return RpcOutcome.Ok(w => w.WriteBool(ok));
        });
    }

    private static RpcOutcome HandleVerifyHash(BinaryPayloadReader reader)
    {
        byte[] spkiDer = reader.ReadBytes();
        byte hashAlg = reader.ReadU8();
        byte pad = reader.ReadU8();
        byte[] hash = reader.ReadBytes();
        byte[] sig = reader.ReadBytes();
        reader.EnsureExhausted();

        var (algName, isSha3) = ParseHashAlg(hashAlg);
        RSASignaturePadding sigPad = ParseSigPadding(pad);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(spkiDer, out _);
            bool ok;
            try
            {
                ok = rsa.VerifyHash(hash, sig, algName, sigPad);
            }
            catch (PlatformNotSupportedException) when (isSha3 && hash.Length == ExpectedHashLen(hashAlg))
            {
                return RpcOutcome.ExpectedError("Sha3NotSupported");
            }
            return RpcOutcome.Ok(w => w.WriteBool(ok));
        });
    }

    private static RpcOutcome HandleSignPssDeterministic(BinaryPayloadReader reader)
    {
        _ = reader.ReadBytes();
        _ = reader.ReadU8();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("DotrsProducerOnly");
    }

    private static int ExpectedHashLen(byte alg) => alg switch
    {
        0 => 20,
        1 or 4 => 32,
        2 or 5 => 48,
        3 or 6 => 64,
        _ => -1
    };
}
