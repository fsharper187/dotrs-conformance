using System.Security.Cryptography;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// v1.3 ユニット conf-26（RSA 暗号化・復号・ライブ鍵生成スモーク）の .NET 11 側ハンドラです。
/// </summary>
public sealed partial class Conf26_Rsa
{
    private static (RSAEncryptionPadding Pad, bool IsSha3) ParseEncPadding(byte pad) => pad switch
    {
        0 => (RSAEncryptionPadding.Pkcs1, false),
        1 => (RSAEncryptionPadding.OaepSHA1, false),
        2 => (RSAEncryptionPadding.OaepSHA256, false),
        3 => (RSAEncryptionPadding.OaepSHA384, false),
        4 => (RSAEncryptionPadding.OaepSHA512, false),
        5 => (RSAEncryptionPadding.OaepSHA3_256, true),
        6 => (RSAEncryptionPadding.OaepSHA3_384, true),
        7 => (RSAEncryptionPadding.OaepSHA3_512, true),
        _ => throw new RpcProtocolException($"未知の RSA 暗号化パディング識別子です: {pad}")
    };

    private static RpcOutcome HandleEncrypt(BinaryPayloadReader reader)
    {
        byte[] spkiDer = reader.ReadBytes();
        byte pad = reader.ReadU8();
        byte[] plaintext = reader.ReadBytes();
        reader.EnsureExhausted();

        var (encPad, isSha3) = ParseEncPadding(pad);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(spkiDer, out _);
            byte[] ct;
            try
            {
                ct = rsa.Encrypt(plaintext, encPad);
            }
            catch (PlatformNotSupportedException) when (isSha3)
            {
                return RpcOutcome.ExpectedError("Sha3NotSupported");
            }
            return RpcOutcome.Ok(w => w.WriteBytes(ct));
        });
    }

    private static RpcOutcome HandleDecrypt(BinaryPayloadReader reader)
    {
        byte[] keyDer = reader.ReadBytes();
        bool isPrivate = reader.ReadBool();
        byte pad = reader.ReadU8();
        byte[] ciphertext = reader.ReadBytes();
        reader.EnsureExhausted();

        var (encPad, isSha3) = ParseEncPadding(pad);
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var rsa = RSA.Create();
            if (isPrivate) rsa.ImportPkcs8PrivateKey(keyDer, out _);
            else rsa.ImportSubjectPublicKeyInfo(keyDer, out _);
            byte[] pt;
            try
            {
                pt = rsa.Decrypt(ciphertext, encPad);
            }
            catch (PlatformNotSupportedException) when (isSha3 && isPrivate)
            {
                return RpcOutcome.ExpectedError("Sha3NotSupported");
            }
            return RpcOutcome.Ok(w => w.WriteBytes(pt));
        });
    }

    private static RpcOutcome HandleEncryptOaepDeterministic(BinaryPayloadReader reader)
    {
        _ = reader.ReadBytes();
        _ = reader.ReadU8();
        _ = reader.ReadBytes();
        _ = reader.ReadBytes();
        reader.EnsureExhausted();
        return RpcOutcome.ExpectedError("DotrsProducerOnly");
    }

    private static RpcOutcome HandleLiveGenerateSmoke(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();
        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var rsa = RSA.Create(2048);
            byte[] msg = "dotrs-rsa-live-smoke"u8.ToArray();
            byte[] s1 = rsa.SignData(msg, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            bool v1 = rsa.VerifyData(msg, s1, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            byte[] s2 = rsa.SignData(msg, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            bool v2 = rsa.VerifyData(msg, s2, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            byte[] c1 = rsa.Encrypt(msg, RSAEncryptionPadding.OaepSHA256);
            bool d1 = rsa.Decrypt(c1, RSAEncryptionPadding.OaepSHA256).AsSpan().SequenceEqual(msg);
            byte[] c2 = rsa.Encrypt(msg, RSAEncryptionPadding.Pkcs1);
            bool d2 = rsa.Decrypt(c2, RSAEncryptionPadding.Pkcs1).AsSpan().SequenceEqual(msg);
            bool ok = rsa.KeySize == 2048 && v1 && v2 && d1 && d2;
            return RpcOutcome.Ok(w => w.WriteBool(ok));
        });
    }
}
