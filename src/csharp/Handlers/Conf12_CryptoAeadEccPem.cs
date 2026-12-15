using System.Security.Cryptography;
using System.Text;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ユニット conf-12（System.Security.Cryptography 後半：AEAD・楕円曲線・PEM/DER 鍵）の .NET 11 側ハンドラです。
/// </summary>
public sealed partial class Conf12_CryptoAeadEccPem : IHandlerModule
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private const string P256Oid = "1.2.840.10045.3.1.7";

    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Security.Cryptography.AesGcm.EncryptDetached", HandleAesGcmEncryptDetached);
        registry.Register("System.Security.Cryptography.AesGcm.DecryptDetached", HandleAesGcmDecryptDetached);
        registry.Register("System.Security.Cryptography.ChaCha20Poly1305.EncryptDetached", HandleChaChaEncryptDetached);
        registry.Register("System.Security.Cryptography.ChaCha20Poly1305.DecryptDetached", HandleChaChaDecryptDetached);
        registry.Register("System.Security.Cryptography.P256.VerifySignature", HandleP256VerifySignature);
        registry.Register("System.Security.Cryptography.P256.SignAndVerify", HandleP256SignAndVerify);
        registry.Register("System.Security.Cryptography.P256.Ecdh", HandleP256Ecdh);
        registry.Register("System.Security.Cryptography.KeyFormat.ImportPrivateKey", HandleImportPrivateKey);
        registry.Register("System.Security.Cryptography.KeyFormat.ImportPublicKey", HandleImportPublicKey);
        registry.Register("System.Security.Cryptography.Pem.Encode", HandlePemEncode);
        registry.Register("System.Security.Cryptography.Pem.Decode", HandlePemDecode);
    }

    private static RpcOutcome HandleAesGcmEncryptDetached(BinaryPayloadReader reader)
    {
        _ = reader.ReadU32();
        byte[] key = reader.ReadBytes();
        byte[] nonce = reader.ReadBytes();
        byte[] aad = reader.ReadBytes();
        byte[] plaintext = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var aes = new AesGcm(key, 16);
            var ciphertext = new byte[plaintext.Length];
            var tag = new byte[16];
            aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(ciphertext);
                w.WriteBytes(tag);
            });
        });
    }

    private static RpcOutcome HandleAesGcmDecryptDetached(BinaryPayloadReader reader)
    {
        _ = reader.ReadU32();
        byte[] key = reader.ReadBytes();
        byte[] nonce = reader.ReadBytes();
        byte[] aad = reader.ReadBytes();
        byte[] ciphertext = reader.ReadBytes();
        byte[] tag = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var aes = new AesGcm(key, 16);
            var plaintext = new byte[ciphertext.Length];
            aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            return RpcOutcome.Ok(w => w.WriteBytes(plaintext));
        });
    }

    private static RpcOutcome HandleChaChaEncryptDetached(BinaryPayloadReader reader)
    {
        byte[] key = reader.ReadBytes();
        byte[] nonce = reader.ReadBytes();
        byte[] aad = reader.ReadBytes();
        byte[] plaintext = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var cipher = new ChaCha20Poly1305(key);
            var ciphertext = new byte[plaintext.Length];
            var tag = new byte[16];
            cipher.Encrypt(nonce, plaintext, ciphertext, tag, aad);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(ciphertext);
                w.WriteBytes(tag);
            });
        });
    }

    private static RpcOutcome HandleChaChaDecryptDetached(BinaryPayloadReader reader)
    {
        byte[] key = reader.ReadBytes();
        byte[] nonce = reader.ReadBytes();
        byte[] aad = reader.ReadBytes();
        byte[] ciphertext = reader.ReadBytes();
        byte[] tag = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var cipher = new ChaCha20Poly1305(key);
            var plaintext = new byte[ciphertext.Length];
            cipher.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            return RpcOutcome.Ok(w => w.WriteBytes(plaintext));
        });
    }

    private static RpcOutcome HandleP256VerifySignature(BinaryPayloadReader reader)
    {
        byte[] publicSec1 = reader.ReadBytes();
        byte[] message = reader.ReadBytes();
        byte[] signature = reader.ReadBytes();
        bool isDer = reader.ReadBool();
        bool isPrehashed = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            ECParameters ecParams = BuildP256PublicParams(publicSec1);
            using var ecdsa = ECDsa.Create(ecParams);
            DSASignatureFormat fmt = isDer
                ? DSASignatureFormat.Rfc3279DerSequence
                : DSASignatureFormat.IeeeP1363FixedFieldConcatenation;

            bool ok = isPrehashed
                ? ecdsa.VerifyHash(message, signature, fmt)
                : ecdsa.VerifyData(message, signature, HashAlgorithmName.SHA256, fmt);

            if (!ok)
            {
                throw new CryptographicException("SignatureVerificationFailed");
            }

            return RpcOutcome.Ok(static w => w.WriteBool(true));
        });
    }

    private static RpcOutcome HandleP256SignAndVerify(BinaryPayloadReader reader)
    {
        byte[] secretBytes = reader.ReadBytes();
        byte[] publicSec1 = reader.ReadBytes();
        byte[] message = reader.ReadBytes();
        bool isDer = reader.ReadBool();
        bool isPrehashed = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            ECParameters ecParams = BuildP256PrivateParams(secretBytes, publicSec1);
            using var ecdsa = ECDsa.Create(ecParams);
            DSASignatureFormat fmt = isDer
                ? DSASignatureFormat.Rfc3279DerSequence
                : DSASignatureFormat.IeeeP1363FixedFieldConcatenation;

            byte[] sig1 = isPrehashed
                ? ecdsa.SignHash(message, fmt)
                : ecdsa.SignData(message, HashAlgorithmName.SHA256, fmt);
            byte[] sig2 = isPrehashed
                ? ecdsa.SignHash(message, fmt)
                : ecdsa.SignData(message, HashAlgorithmName.SHA256, fmt);

            bool verified1 = isPrehashed
                ? ecdsa.VerifyHash(message, sig1, fmt)
                : ecdsa.VerifyData(message, sig1, HashAlgorithmName.SHA256, fmt);
            bool verified2 = isPrehashed
                ? ecdsa.VerifyHash(message, sig2, fmt)
                : ecdsa.VerifyData(message, sig2, HashAlgorithmName.SHA256, fmt);

            if (!verified1 || !verified2)
            {
                throw new CryptographicException("SelfVerifyFailed");
            }

            bool deterministic = sig1.AsSpan().SequenceEqual(sig2);
            return RpcOutcome.Ok(w =>
            {
                w.WriteBytes(sig1);
                w.WriteBytes(sig2);
                w.WriteBool(deterministic);
                w.WriteBool(true);
            });
        });
    }

    private static RpcOutcome HandleP256Ecdh(BinaryPayloadReader reader)
    {
        byte[] secretBytes = reader.ReadBytes();
        byte[] selfPublicSec1 = reader.ReadBytes();
        byte[] peerPublicSec1 = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var alice = ECDiffieHellman.Create(BuildP256PrivateParams(secretBytes, selfPublicSec1));
            using var bob = ECDiffieHellman.Create(BuildP256PublicParams(peerPublicSec1));
            byte[] shared = alice.DeriveRawSecretAgreement(bob.PublicKey);
            return RpcOutcome.Ok(w => w.WriteBytes(shared));
        });
    }

    private static RpcOutcome HandleImportPrivateKey(BinaryPayloadReader reader)
    {
        byte format = reader.ReadU8();
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ecdsa = ECDsa.Create();
            switch (format)
            {
                case 0:
                {
                    string pem = StrictUtf8.GetString(data);
                    EnsurePemLabelIsPrivateOrEc(pem);
                    ecdsa.ImportFromPem(pem);
                    break;
                }
                case 1:
                {
                    ecdsa.ImportPkcs8PrivateKey(data, out _);
                    break;
                }
                case 2:
                {
                    string pem = StrictUtf8.GetString(data);
                    EnsurePemLabelEquals(pem, "PRIVATE KEY");
                    ecdsa.ImportFromPem(pem);
                    break;
                }
                case 3:
                {
                    ecdsa.ImportECPrivateKey(data, out _);
                    break;
                }
                case 4:
                {
                    string pem = StrictUtf8.GetString(data);
                    EnsurePemLabelEquals(pem, "EC PRIVATE KEY");
                    ecdsa.ImportFromPem(pem);
                    break;
                }
                default:
                    throw new ArgumentOutOfRangeException(nameof(format), "未知の秘密鍵形式です");
            }

            byte[] pubSec1 = ExportP256UncompressedSec1(ecdsa);
            return RpcOutcome.Ok(w =>
            {
                w.WriteU8(1);
                w.WriteBytes(pubSec1);
            });
        });
    }

    private static RpcOutcome HandleImportPublicKey(BinaryPayloadReader reader)
    {
        bool isPem = reader.ReadBool();
        byte[] data = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ecdsa = ECDsa.Create();
            if (isPem)
            {
                string pem = StrictUtf8.GetString(data);
                EnsurePemLabelEquals(pem, "PUBLIC KEY");
                ecdsa.ImportFromPem(pem);
            }
            else
            {
                ecdsa.ImportSubjectPublicKeyInfo(data, out _);
            }

            byte[] pubSec1 = ExportP256UncompressedSec1(ecdsa);
            return RpcOutcome.Ok(w =>
            {
                w.WriteU8(1);
                w.WriteBytes(pubSec1);
            });
        });
    }

    private static RpcOutcome HandlePemEncode(BinaryPayloadReader reader)
    {
        string label = reader.ReadString();
        byte[] der = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            string pem = PemEncoding.WriteString(label, der);
            return RpcOutcome.Ok(w => w.WriteString(pem));
        });
    }

    private static RpcOutcome HandlePemDecode(BinaryPayloadReader reader)
    {
        string pem = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (!PemEncoding.TryFind(pem, out PemFields fields))
            {
                throw new CryptographicException("InvalidPem");
            }

            string label = pem.AsSpan(fields.Label).ToString();
            ReadOnlySpan<char> base64Span = pem.AsSpan(fields.Base64Data);
            var der = new byte[fields.DecodedDataLength];
            if (!Convert.TryFromBase64Chars(base64Span, der, out int bytesWritten) || bytesWritten != fields.DecodedDataLength)
            {
                throw new CryptographicException("InvalidPemBase64");
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteString(label);
                w.WriteBytes(der);
            });
        });
    }

    private static ECParameters BuildP256PublicParams(byte[] publicSec1)
    {
        if (publicSec1.Length != 65 || publicSec1[0] != 0x04)
        {
            throw new CryptographicException("InvalidPublicKeySec1Format");
        }

        return new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = publicSec1.AsSpan(1, 32).ToArray(),
                Y = publicSec1.AsSpan(33, 32).ToArray(),
            },
        };
    }

    private static ECParameters BuildP256PrivateParams(byte[] secretBytes, byte[] publicSec1)
    {
        if (secretBytes.Length != 32)
        {
            throw new CryptographicException("InvalidPrivateKeyLength");
        }

        if (publicSec1.Length != 65 || publicSec1[0] != 0x04)
        {
            throw new CryptographicException("InvalidPublicKeySec1Format");
        }

        return new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = (byte[])secretBytes.Clone(),
            Q = new ECPoint
            {
                X = publicSec1.AsSpan(1, 32).ToArray(),
                Y = publicSec1.AsSpan(33, 32).ToArray(),
            },
        };
    }

    private static byte[] ExportP256UncompressedSec1(ECDsa ecdsa)
    {
        ECParameters p = ecdsa.ExportParameters(includePrivateParameters: false);
        string? oidValue = p.Curve.Oid?.Value;
        string? friendly = p.Curve.Oid?.FriendlyName;
        bool isP256 = string.Equals(oidValue, P256Oid, StringComparison.Ordinal)
            || string.Equals(friendly, "nistP256", StringComparison.OrdinalIgnoreCase)
            || string.Equals(friendly, "ECDSA_P256", StringComparison.OrdinalIgnoreCase);

        if (!isP256 || p.Q.X is null || p.Q.Y is null || p.Q.X.Length != 32 || p.Q.Y.Length != 32)
        {
            throw new CryptographicException("UnsupportedCurveOrInvalidPoint");
        }

        var sec1 = new byte[65];
        sec1[0] = 0x04;
        p.Q.X.CopyTo(sec1, 1);
        p.Q.Y.CopyTo(sec1, 33);
        return sec1;
    }

    private static void EnsurePemLabelEquals(string pem, string expectedLabel)
    {
        if (!PemEncoding.TryFind(pem, out PemFields fields))
        {
            throw new CryptographicException("InvalidPem");
        }

        ReadOnlySpan<char> actualLabel = pem.AsSpan(fields.Label);
        if (!actualLabel.Equals(expectedLabel, StringComparison.Ordinal))
        {
            throw new CryptographicException("PemLabelMismatch");
        }
    }

    private static void EnsurePemLabelIsPrivateOrEc(string pem)
    {
        if (!PemEncoding.TryFind(pem, out PemFields fields))
        {
            throw new CryptographicException("InvalidPem");
        }

        ReadOnlySpan<char> actualLabel = pem.AsSpan(fields.Label);
        if (!actualLabel.Equals("PRIVATE KEY", StringComparison.Ordinal)
            && !actualLabel.Equals("EC PRIVATE KEY", StringComparison.Ordinal))
        {
            throw new CryptographicException("PemLabelUnsupported");
        }
    }
}
