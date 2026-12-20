using System.Security.Cryptography;
using System.Text;
using Client.Files;
using Core;
using Core.Algorithms;
using Core.Interfaces;
using Core.Modes;
using PaddingMode = Core.Paddings.PaddingMode;

namespace Client.Services;

public static class FileCryptoService
{
    public static ISymmetricCipher CreateCipher(CipherAlgorithm algorithm, byte[] key)
    {
        return algorithm switch
        {
            CipherAlgorithm.Loki97 => new LOKI97(key),
            CipherAlgorithm.MacGuffin => new MacGuffin(key),
            _ => throw new ArgumentException("Неизвестный алгоритм.")
        };
    }

    // ключ 128 бит из пароля: первые 16 байт SHA-256 от введённой строки
    public static byte[] DeriveKey(string password)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(password));
        return hash[..16];
    }

    // шифрует файл и дописывает заголовок (алгоритм, режим, набивка, IV) в начало
    public static byte[] Encrypt(byte[] plain, CipherAlgorithm algorithm, EncryptionMode mode, PaddingMode padding, string password)
    {
        ISymmetricCipher cipher = CreateCipher(algorithm, DeriveKey(password));
        byte[] iv = mode == EncryptionMode.Ecb
            ? []
            : RandomNumberGenerator.GetBytes(cipher.BlockSizeBytes);

        var context = new SymmetricCipherContext(cipher, mode, padding);
        byte[] cipherText = context.Encrypt(plain, iv.Length == 0 ? null : iv);

        byte[] headerBytes = new FileHeader(algorithm, mode, padding, iv).ToBytes();
        byte[] result = new byte[headerBytes.Length + cipherText.Length];
        Buffer.BlockCopy(headerBytes, 0, result, 0, headerBytes.Length);
        Buffer.BlockCopy(cipherText, 0, result, headerBytes.Length, cipherText.Length);
        return result;
    }

    // читает параметры из заголовка и расшифровывает файл
    public static (byte[] Plain, FileHeader Header) Decrypt(byte[] encryptedFile, string password)
    {
        var (header, offset) = FileHeader.ReadFrom(encryptedFile);
        ISymmetricCipher cipher = CreateCipher(header.Algorithm, DeriveKey(password));

        var context = new SymmetricCipherContext(cipher, header.Mode, header.Padding);
        byte[] cipherText = encryptedFile[offset..];
        byte[] plain = context.Decrypt(cipherText, header.Iv.Length == 0 ? null : header.Iv);
        return (plain, header);
    }
}
